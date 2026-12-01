from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from typing import Any, Mapping
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))
SPEC = importlib.util.spec_from_file_location("nas_state", ROOT / "services" / "nas_state.py")
assert SPEC and SPEC.loader
state = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = state
SPEC.loader.exec_module(state)


class StateBundleTests(unittest.TestCase):
    def seed_recovery(self, status="manual-recovery-required"):
        state.secure_rollback_root()
        rollback = state.DEFAULT_ROLLBACK_ROOT / "rollback-needed.tar.gz"
        rollback.write_bytes(b"recovery evidence")
        os.utime(rollback, (1, 1))
        record = {
            "schemaVersion": 1,
            "workflow": "state-restore",
            "status": status,
            "restoreId": "a" * 24,
            "rollbackBundle": str(rollback),
            "unitSnapshot": {"app.service": True},
            "primaryError": "original failure",
        }
        state.atomic_write_json(state.RESTORE_JOURNAL, record)
        return rollback, state.RESTORE_JOURNAL.read_bytes()

    def test_rejected_restore_preserves_unresolved_evidence(self):
        root = pathlib.Path(self.temporary.name)
        public = root / "public"
        public.write_text("saved")
        registry = self.registry(public, root / "secret", root / "missing")
        bundle = root / "bundle.tar.gz"
        with mock.patch.dict(os.environ, self.environment(registry)):
            state.export_bundle(bundle, include_sensitive=False)
            for phase in (
                "manual-recovery-required",
                "preparing",
                "capturing-rollback",
                "rollback-captured",
                "quiescing",
                "quiesced",
                "state-applied",
                "rolling-back",
                "unknown-future-phase",
            ):
                for candidate, host in (
                    (bundle, socket.gethostname()),
                    (bundle, "wrong-host"),
                    (root / "missing.tar.gz", socket.gethostname()),
                ):
                    with self.subTest(phase=phase, candidate=candidate, host=host):
                        rollback, evidence = self.seed_recovery(phase)
                        with self.assertRaises(state.StateError):
                            state.restore_bundle(
                                candidate, confirm_host=host, allow_partial=False, include_sensitive=False
                            )
                        self.assertEqual(state.RESTORE_JOURNAL.read_bytes(), evidence)
                        self.assertTrue(rollback.exists())

    def test_pruning_pins_unresolved_recovery_even_beyond_age_and_count(self):
        for phase in (
            "manual-recovery-required",
            "preparing",
            "capturing-rollback",
            "rollback-captured",
            "quiescing",
            "quiesced",
            "state-applied",
            "rolling-back",
            "unknown-future-phase",
        ):
            with self.subTest(phase=phase):
                rollback, evidence = self.seed_recovery(phase)
                expendable = state.DEFAULT_ROLLBACK_ROOT / "rollback-expendable.tar.gz"
                expendable.write_bytes(b"old")
                with mock.patch.object(state, "ROLLBACK_RETAIN_COUNT", 0):
                    state.prune_rollbacks()
                self.assertTrue(rollback.exists())
                self.assertFalse(expendable.exists())
                self.assertEqual(state.RESTORE_JOURNAL.read_bytes(), evidence)

    def test_corrupt_or_unrecognized_schema_blocks_restore_and_pruning(self):
        for value in (b"{broken", b"[]", b'{"schemaVersion":2}', b'{"status":"unknown"}'):
            rollback, _ = self.seed_recovery()
            state.RESTORE_JOURNAL.write_bytes(value)
            with mock.patch.object(state, "ROLLBACK_RETAIN_COUNT", 0):
                with self.assertRaises(state.StateError):
                    state.prune_rollbacks()
            with mock.patch.object(state, "require_root"):
                with self.assertRaises(state.StateError):
                    state.restore_bundle(
                        pathlib.Path("missing"),
                        confirm_host=socket.gethostname(),
                        allow_partial=False,
                        include_sensitive=False,
                    )
            self.assertTrue(rollback.exists())
            self.assertEqual(state.RESTORE_JOURNAL.read_bytes(), value)

    def test_acknowledgement_archives_evidence_and_allows_new_restore(self):
        rollback, evidence = self.seed_recovery()
        with mock.patch.object(state, "require_root"):
            for restore_id, host in (("wrong", socket.gethostname()), ("a" * 24, "wrong")):
                with self.assertRaises(state.StateError):
                    state.acknowledge_restore_recovery(restore_id, confirm_host=host)
                self.assertEqual(state.RESTORE_JOURNAL.read_bytes(), evidence)
            result = state.acknowledge_restore_recovery("a" * 24, confirm_host=socket.gethostname())
        self.assertEqual(json.loads(pathlib.Path(result["evidence"]).read_text()), json.loads(evidence))
        state.restore_journal_update("preparing", restoreId="b" * 24, rollbackBundle=None)
        record = json.loads(state.RESTORE_JOURNAL.read_text())
        self.assertNotIn("primaryError", record)
        self.assertNotIn("unitSnapshot", record)
        with mock.patch.object(state, "ROLLBACK_RETAIN_COUNT", 0):
            state.prune_rollbacks()
        self.assertFalse(rollback.exists())

    def test_interruption_persists_rollback_and_unit_snapshot_before_actions(self):
        root = pathlib.Path(self.temporary.name)
        public = root / "public"
        public.write_text("saved")
        bundle = root / "bundle.tar.gz"
        with mock.patch.dict(os.environ, self.environment(self.registry(public, root / "secret", root / "missing"))):
            state.export_bundle(bundle, include_sensitive=False)
            public.write_text("current")
            for action, phase in (("export_bundle", "capturing-rollback"), ("stop_active_units", "quiescing")):
                with self.subTest(action=action):
                    state.RESTORE_JOURNAL.unlink(missing_ok=True)
                    with (
                        mock.patch.object(state, "capture_unit_state", return_value={"app.service": True}),
                        mock.patch.object(state, action, side_effect=KeyboardInterrupt),
                    ):
                        with self.assertRaises(KeyboardInterrupt):
                            state.restore_bundle(
                                bundle, confirm_host=socket.gethostname(), allow_partial=True, include_sensitive=False
                            )
                    journal = json.loads(state.RESTORE_JOURNAL.read_text())
                    self.assertEqual(journal["status"], phase)
                    self.assertEqual(journal["unitSnapshot"], {"app.service": True})
                    self.assertIsNotNone(journal["rollbackBundle"])
                    if action == "stop_active_units":
                        rollback = pathlib.Path(journal["rollbackBundle"])
                        with mock.patch.object(state, "ROLLBACK_RETAIN_COUNT", 0):
                            state.prune_rollbacks()
                        self.assertTrue(rollback.exists())

    def test_interruption_after_path_apply_pins_valid_rollback(self):
        root = pathlib.Path(self.temporary.name)
        public = root / "public"
        public.write_text("saved")
        bundle = root / "bundle.tar.gz"
        update = state.restore_journal_update

        def interrupt_before_commit(status, **fields):
            if status == "state-applied":
                raise KeyboardInterrupt
            update(status, **fields)

        with mock.patch.dict(os.environ, self.environment(self.registry(public, root / "secret", root / "missing"))):
            state.export_bundle(bundle, include_sensitive=False)
            public.write_text("current")
            rollback_digest = state.hash_path(public)
            with (
                mock.patch.object(state, "capture_unit_state", return_value={"app.service": True}),
                mock.patch.object(state, "stop_active_units"),
                mock.patch.object(state, "restore_journal_update", side_effect=interrupt_before_commit),
                self.assertRaises(KeyboardInterrupt),
            ):
                state.restore_bundle(
                    bundle, confirm_host=socket.gethostname(), allow_partial=True, include_sensitive=False
                )
            self.assertEqual(public.read_text(), "saved")
            journal = json.loads(state.RESTORE_JOURNAL.read_text())
            self.assertEqual(journal["status"], "quiesced")
            self.assertEqual(journal["unitSnapshot"], {"app.service": True})
            rollback = pathlib.Path(journal["rollbackBundle"])
            os.utime(rollback, (1, 1))
            old = rollback.parent / "rollback-1-unused.tar.gz"
            old.touch()
            os.utime(old, (1, 1))
            with mock.patch.multiple(state, ROLLBACK_RETAIN_COUNT=0, ROLLBACK_RETAIN_SECONDS=1):
                state.prune_rollbacks()
            self.assertFalse(old.exists())
            [entry] = [item for item in state.validate_bundle(rollback)["entries"] if item["name"] == "public"]
            self.assertEqual(rollback_digest, entry["digest"])
            with self.assertRaisesRegex(state.StateError, "recovery"):
                state.require_resolved_restore()

    def test_failed_acknowledgement_archive_does_not_release_recovery(self):
        _, evidence = self.seed_recovery()
        with (
            mock.patch.object(state, "require_root"),
            mock.patch.object(state, "atomic_write_json", side_effect=OSError("disk full")),
        ):
            with self.assertRaises(OSError):
                state.acknowledge_restore_recovery("a" * 24, confirm_host=socket.gethostname())
        self.assertEqual(state.RESTORE_JOURNAL.read_bytes(), evidence)

    def test_archive_directory_is_durable_before_acknowledgement(self):
        _, evidence = self.seed_recovery()
        archive = state.RESTORE_JOURNAL.parent / "restore-recovery" / f"{'a' * 24}.json"
        events = []
        update = state.restore_journal_update

        def sync_parent(path):
            self.assertEqual(path, state.RESTORE_JOURNAL.parent)
            self.assertEqual(json.loads(archive.read_text()), json.loads(evidence))
            self.assertEqual(state.RESTORE_JOURNAL.read_bytes(), evidence)
            events.append("archive-parent-synced")

        def acknowledge(status, **fields):
            self.assertEqual(events, ["archive-parent-synced"])
            events.append(status)
            update(status, **fields)

        with (
            mock.patch.object(state, "require_root"),
            mock.patch.object(state, "fsync_directory", side_effect=sync_parent, create=True),
            mock.patch.object(state, "restore_journal_update", side_effect=acknowledge),
        ):
            state.acknowledge_restore_recovery("a" * 24, confirm_host=socket.gethostname())
        self.assertEqual(events, ["archive-parent-synced", "recovery-acknowledged"])

    def test_failed_or_interrupted_archive_directory_sync_keeps_recovery_block_and_pin(self):
        for error in (OSError("directory sync failed"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                rollback, evidence = self.seed_recovery()
                with (
                    mock.patch.object(state, "require_root"),
                    mock.patch.object(state, "fsync_directory", side_effect=error, create=True),
                ):
                    with self.assertRaises(type(error)):
                        state.acknowledge_restore_recovery("a" * 24, confirm_host=socket.gethostname())
                self.assertEqual(state.RESTORE_JOURNAL.read_bytes(), evidence)
                with self.assertRaises(state.StateError):
                    state.require_resolved_restore()
                with mock.patch.object(state, "ROLLBACK_RETAIN_COUNT", 0):
                    state.prune_rollbacks()
                self.assertTrue(rollback.exists())

    def test_nested_update_restore_keeps_existing_coordination_contract(self):
        args = state.parser().parse_args(
            [
                "restore",
                "/tmp/update.tar.gz",
                "--apply",
                "--confirm-host",
                "host",
                "--allow-partial",
                "--include-sensitive",
                "--restore-absence",
            ]
        )
        with (
            mock.patch.object(state, "parser") as parser,
            mock.patch.object(state, "validate_coordination_token", return_value=None) as validate,
            mock.patch.object(state, "acquire_operation") as acquire,
            mock.patch.object(state, "restore_bundle", return_value={"ok": True}) as restore,
            mock.patch.dict(os.environ, {state.COORDINATION_TOKEN_ENV: "a" * 32}),
            mock.patch("builtins.print"),
        ):
            parser.return_value.parse_args.return_value = args
            state.main()
        validate.assert_called_once_with("a" * 32, ("appliance",))
        acquire.assert_not_called()
        restore.assert_called_once_with(
            pathlib.Path("/tmp/update.tar.gz"),
            confirm_host="host",
            allow_partial=True,
            include_sensitive=True,
            restore_absence=True,
            allow_network_disconnect=False,
        )

    def test_recovery_and_pruning_cli_hold_appliance_lock(self):
        for argv in (
            ["acknowledge-recovery", "--restore-id", "a" * 24, "--confirm-host", socket.gethostname()],
            ["prune-rollbacks"],
        ):
            with self.subTest(argv=argv):
                self.seed_recovery()
                args = state.parser().parse_args(argv)
                with (
                    mock.patch.object(state, "parser") as parser,
                    mock.patch.object(state, "require_root"),
                    mock.patch.object(state, "acquire_operation", return_value=contextlib.nullcontext()) as acquire,
                    mock.patch("builtins.print"),
                ):
                    parser.return_value.parse_args.return_value = args
                    state.main()
                acquire.assert_called_once_with(
                    "state-recovery-acknowledge" if argv[0] == "acknowledge-recovery" else "state-prune-rollbacks",
                    ("appliance",),
                )

    def test_external_network_edit_after_policy_check_does_not_affect_application_restore(self):
        root = pathlib.Path(self.temporary.name)
        profile, app = root / "profile", root / "app"
        registry = json.loads(self.registry(profile, app, root / "missing"))[:2]
        registry[0]["name"] = "networkmanager"
        registry[1]["sensitive"] = False
        bundle = root / "config.tar.gz"
        check_network = state.require_network_restore_acknowledgement

        def edit_network_after_check(*args):
            result = check_network(*args)
            profile.write_text("external network edit")
            return result

        with mock.patch.dict(os.environ, self.environment(json.dumps(registry))):
            for app_changed in (False, True):
                with self.subTest(app_changed=app_changed):
                    profile.write_text("saved network")
                    app.write_text("saved application")
                    state.export_bundle(bundle, include_sensitive=False)
                    if app_changed:
                        app.write_text("current application")
                    with (
                        mock.patch.object(
                            state, "require_network_restore_acknowledgement", side_effect=edit_network_after_check
                        ),
                        mock.patch.object(state, "capture_unit_state", return_value={"app.service": True}),
                        mock.patch.object(state, "stop_active_units") as stop,
                        mock.patch.object(state, "reapply_runtime_consumers"),
                        mock.patch.object(state, "export_bundle", wraps=state.export_bundle) as capture,
                    ):
                        result = state.restore_bundle(
                            bundle, confirm_host=socket.gethostname(), allow_partial=False, include_sensitive=False
                        )
                    self.assertTrue(result["ok"])
                    self.assertEqual(profile.read_text(), "external network edit")
                    self.assertEqual(app.read_text(), "saved application")
                    if app_changed:
                        stop.assert_called_once()
                        capture.assert_called_once()
                    else:
                        self.assertTrue(result["skipped"])
                        stop.assert_not_called()
                        capture.assert_not_called()

    def test_network_comparison_error_remains_diagnosable_and_requires_acknowledgement(self):
        authority = state.Authority("networkmanager", "/etc/NetworkManager/system-connections")
        manifest = {"entries": [{"name": "networkmanager", "status": "captured", "payload": "payload/network"}]}
        error = PermissionError("network profile read denied")
        with (
            mock.patch.object(state, "authorities", return_value=(authority,)),
            mock.patch.object(state, "restored_content_matches", side_effect=error),
        ):
            with self.assertRaisesRegex(state.StateError, "network profile read denied") as caught:
                state.require_network_restore_acknowledgement(pathlib.Path("/staging"), manifest, False)
            self.assertIs(caught.exception.__cause__, error)
            self.assertTrue(state.require_network_restore_acknowledgement(pathlib.Path("/staging"), manifest, True))

    def test_failed_application_restore_preserves_a_later_external_network_change(self):
        root = pathlib.Path(self.temporary.name)
        profile, app = root / "profile", root / "app"
        profile.write_text("same network")
        app.write_text("saved application config")
        registry = json.loads(self.registry(profile, app, root / "missing"))[:2]
        registry[0]["name"] = "networkmanager"
        registry[1]["sensitive"] = False
        bundle = root / "config.tar.gz"
        reapply_attempts = 0

        def fail_after_network_change(snapshot):
            nonlocal reapply_attempts
            reapply_attempts += 1
            if reapply_attempts == 1:
                profile.write_text("external network change")
                raise state.StateError("application restart failed")

        with mock.patch.dict(os.environ, self.environment(json.dumps(registry))):
            state.export_bundle(bundle, include_sensitive=False)
            app.write_text("current application config")
            with (
                mock.patch.object(
                    state, "restore_units", return_value=("NetworkManager.service", "firewalld.service", "app.service")
                ),
                mock.patch.object(state, "capture_unit_state", return_value={"app.service": True}) as capture,
                mock.patch.object(state, "stop_active_units") as stop,
                mock.patch.object(state, "reapply_runtime_consumers", side_effect=fail_after_network_change) as reapply,
            ):
                with self.assertRaisesRegex(state.StateError, "application restart failed"):
                    state.restore_bundle(
                        bundle, confirm_host=socket.gethostname(), allow_partial=False, include_sensitive=False
                    )
            self.assertEqual(capture.call_args_list, [mock.call(["app.service"]), mock.call(("app.service",))])
            self.assertEqual(stop.call_args_list, [mock.call({"app.service": True}), mock.call({"app.service": True})])
            self.assertEqual(
                reapply.call_args_list, [mock.call({"app.service": True}), mock.call({"app.service": True})]
            )
            self.assertEqual(app.read_text(), "current application config")
            self.assertEqual(profile.read_text(), "external network change")
            self.assertEqual(json.loads(state.RESTORE_JOURNAL.read_text())["status"], "failed-rolled-back")

    def test_application_restore_does_not_rewrite_or_stop_unchanged_network_state(self):
        root = pathlib.Path(self.temporary.name)
        profile, app = root / "profile", root / "app"
        profile.write_text("same network")
        app.write_text("saved application config")
        registry = json.loads(self.registry(profile, app, root / "missing"))[:2]
        registry[0]["name"] = "networkmanager"
        registry[1]["sensitive"] = False
        bundle = root / "config.tar.gz"
        with mock.patch.dict(os.environ, self.environment(json.dumps(registry))):
            state.export_bundle(bundle, include_sensitive=False)
            app.write_text("changed application config")
            original_mtime = profile.stat().st_mtime_ns
            with (
                mock.patch.object(
                    state, "restore_units", return_value=("NetworkManager.service", "firewalld.service", "app.service")
                ),
                mock.patch.object(state, "capture_unit_state", return_value={"app.service": True}) as capture,
                mock.patch.object(state, "stop_active_units") as stop,
                mock.patch.object(state, "reapply_runtime_consumers"),
            ):
                result = state.restore_bundle(
                    bundle, confirm_host=socket.gethostname(), allow_partial=False, include_sensitive=False
                )
            self.assertTrue(result["ok"])
            capture.assert_called_once_with(["app.service"])
            stop.assert_called_once_with({"app.service": True})
            self.assertEqual(app.read_text(), "saved application config")
            self.assertEqual(profile.stat().st_mtime_ns, original_mtime)

    def test_network_restore_requires_acknowledgement_before_any_mutation(self):
        root = pathlib.Path(self.temporary.name)
        network = root / "connections"
        network.mkdir()
        profile = network / "lan.nmconnection"
        profile.write_text("old network configuration")
        registry = json.loads(self.registry(network, root / "sensitive", root / "missing"))[:1]
        registry[0]["name"] = "networkmanager"
        bundle = root / "network.tar.gz"
        with mock.patch.dict(os.environ, self.environment(json.dumps(registry))):
            state.export_bundle(bundle, include_sensitive=False)
            profile.write_text("current network configuration")
            with (
                mock.patch.object(state, "export_bundle") as capture,
                mock.patch.object(state, "capture_unit_state") as units,
            ):
                with self.assertRaisesRegex(state.StateError, "allow-network-disconnect"):
                    state.restore_bundle(
                        bundle, confirm_host=socket.gethostname(), allow_partial=False, include_sensitive=False
                    )
                capture.assert_not_called()
                units.assert_not_called()
            self.assertEqual(profile.read_text(), "current network configuration")
            with (
                mock.patch.object(state, "capture_unit_state", return_value={}),
                mock.patch.object(state, "reapply_runtime_consumers"),
            ):
                result = state.restore_bundle(
                    bundle,
                    confirm_host=socket.gethostname(),
                    allow_partial=False,
                    include_sensitive=False,
                    allow_network_disconnect=True,
                )
            self.assertTrue(result["ok"])
            self.assertEqual(profile.read_text(), "old network configuration")

    def test_unchanged_network_restore_needs_no_disconnection_acknowledgement(self):
        root = pathlib.Path(self.temporary.name)
        network = root / "profile"
        network.write_text("same configuration")
        registry = json.loads(self.registry(network, root / "sensitive", root / "missing"))[:1]
        registry[0]["name"] = "networkmanager"
        bundle = root / "network.tar.gz"
        with (
            mock.patch.dict(os.environ, self.environment(json.dumps(registry))),
            mock.patch.object(state, "capture_unit_state", return_value={}),
        ):
            state.export_bundle(bundle, include_sensitive=False)
            self.assertTrue(
                state.restore_bundle(
                    bundle, confirm_host=socket.gethostname(), allow_partial=False, include_sensitive=False
                )["skipped"]
            )

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = pathlib.Path(self.temporary.name)
        self.signing_key = root / "signing-key"
        self.signing_key.write_text("ab" * 32 + "\n")
        self.signing_key.chmod(0o600)
        path_patch = mock.patch.multiple(
            state,
            DEFAULT_ROLLBACK_ROOT=root / "rollbacks",
            DEFAULT_RUNTIME_ROOT=root / "runtime",
            RESTORE_JOURNAL=root / "restore-operation.json",
        )
        path_patch.start()
        self.addCleanup(path_patch.stop)
        environment_patch = mock.patch.dict(
            os.environ,
            {"NAS_STATE_RUNTIME_ROOT": str(root / "runtime")},
        )
        environment_patch.start()
        self.addCleanup(environment_patch.stop)

    def registry(self, public: pathlib.Path, sensitive: pathlib.Path, missing: pathlib.Path) -> str:
        return json.dumps(
            [
                {
                    "name": "public",
                    "source": str(public),
                    "kind": "path",
                    "sensitive": False,
                    "optional": False,
                    "restoreStrategy": "path-policy",
                    "owner": "root",
                    "group": "root",
                    "rootMode": "0640",
                },
                {
                    "name": "sensitive",
                    "source": str(sensitive),
                    "kind": "path",
                    "sensitive": True,
                    "optional": False,
                    "restoreStrategy": "path-policy",
                    "owner": "root",
                    "group": "root",
                    "rootMode": "0600",
                },
                {
                    "name": "optional",
                    "source": str(missing),
                    "kind": "path",
                    "sensitive": False,
                    "optional": True,
                    "restoreStrategy": "path-policy",
                    "owner": "root",
                    "group": "root",
                    "rootMode": "0750",
                },
            ]
        )

    def environment(self, registry: str) -> dict[str, str]:
        return {
            "NAS_STATE_ALLOW_UNPRIVILEGED": "1",
            "NAS_STATE_SIGNING_KEY": str(self.signing_key),
            "NAS_STATE_EXPORT_QUIESCE": "0",
            "NAS_STATE_REGISTRY_JSON": registry,
        }

    def completed(self, returncode: int = 0) -> mock.Mock:
        return mock.Mock(returncode=returncode, stdout="", stderr="")

    def test_state_export_uses_appliance_coordinator_or_valid_parent_proof(self) -> None:
        args = SimpleNamespace(command="export", output=pathlib.Path("/tmp/state.tar.gz"), include_sensitive=False)
        with (
            mock.patch.object(state, "parser") as parser,
            mock.patch.object(state, "acquire_operation", return_value=contextlib.nullcontext()) as acquire,
            mock.patch.object(state, "export_bundle", return_value={"ok": True}),
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("builtins.print"),
        ):
            parser.return_value.parse_args.return_value = args
            state.main()
        acquire.assert_called_once_with("state-export", ("appliance",))

        with (
            mock.patch.object(state, "parser") as parser,
            mock.patch.object(state, "acquire_operation") as acquire,
            mock.patch.object(state, "validate_coordination_token", return_value=None) as validate,
            mock.patch.object(state, "export_bundle", return_value={"ok": True}),
            mock.patch.dict(os.environ, {state.COORDINATION_TOKEN_ENV: "a" * 32}, clear=True),
            mock.patch("builtins.print"),
        ):
            parser.return_value.parse_args.return_value = args
            state.main()
        validate.assert_called_once_with("a" * 32, ("appliance",))
        acquire.assert_not_called()

    def test_real_nested_operation_runner_accepts_state_validator_success_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            operation_root = pathlib.Path(temporary) / "operations"
            operation_root.mkdir(mode=0o700)
            child = (
                "import sys; from unittest import mock; import nas_state as state; "
                "sys.argv=['nas-state','export','/tmp/nas-state-contract-test.tar.gz']; "
                "patch=mock.patch.object(state,'export_bundle',return_value={'ok': True}); "
                "patch.start(); state.main(); patch.stop()"
            )
            environment = os.environ.copy()
            environment["NAS_OPERATION_ROOT"] = str(operation_root)
            environment["PYTHONPATH"] = str(ROOT / "services")
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "services" / "nas_operation_lock.py"),
                    "--action",
                    "nested-state-contract",
                    "--class",
                    "appliance",
                    "--",
                    sys.executable,
                    "-c",
                    child,
                ],
                env=environment,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr or result.stdout)

    def test_state_nested_coordination_proof_fails_closed(self) -> None:
        args = SimpleNamespace(command="export", output=pathlib.Path("/tmp/state.tar.gz"), include_sensitive=False)
        with (
            mock.patch.object(state, "parser") as parser,
            mock.patch.object(
                state,
                "validate_coordination_token",
                side_effect=state.OperationBusyError("coordination proof is invalid"),
            ),
            mock.patch.object(state, "export_bundle") as export,
            mock.patch.dict(os.environ, {state.COORDINATION_TOKEN_ENV: "0" * 32}, clear=True),
            mock.patch("builtins.print"),
        ):
            parser.return_value.parse_args.return_value = args
            with self.assertRaises(SystemExit) as raised:
                state.main()
        self.assertEqual(1, raised.exception.code)
        export.assert_not_called()

    def test_missing_signing_key_cannot_enable_unsigned_bundles(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "NAS_STATE_ALLOW_UNSIGNED": "1",
                "NAS_STATE_SIGNING_KEY": str(pathlib.Path(self.temporary.name) / "missing-key"),
            },
        ):
            with self.assertRaisesRegex(state.StateError, "signing key is unavailable"):
                state.sign_manifest({"entries": []})

    def test_explicit_empty_quiesce_policy_overrides_effective_state(self) -> None:
        effective = pathlib.Path(self.temporary.name) / "effective.json"
        effective.write_text(json.dumps({"services": {}, "derived": {"runtime": {}}}))
        with mock.patch.dict(
            os.environ,
            {
                "NAS_STATE_QUIESCE_UNITS_JSON": "[]",
                "NAS_V2_EFFECTIVE": str(effective),
            },
        ):
            self.assertEqual(state.export_quiesce_units(), ())

    def test_database_preparation_failure_restores_stopped_units(self) -> None:
        snapshot = {"authentik.service": True, "postgresql.service": True}
        with (
            mock.patch.object(state, "require_root"),
            mock.patch.object(state, "authorities", return_value=()),
            mock.patch.object(state, "export_quiesce_units", return_value=tuple(snapshot)),
            mock.patch.object(state, "capture_unit_state", return_value=snapshot),
            mock.patch.object(
                state,
                "run_systemctl",
                side_effect=lambda *args, **kwargs: self.completed(1 if args[0] == "is-active" else 0),
            ) as systemctl,
            mock.patch.object(state, "prepare_database_export", side_effect=state.StateError("preparation failed")),
        ):
            with self.assertRaisesRegex(state.StateError, "preparation failed"):
                state.export_bundle(
                    pathlib.Path(self.temporary.name) / "bundle.tar.gz", include_sensitive=True, quiesce=True
                )
        self.assertEqual(
            [call.args for call in systemctl.call_args_list],
            [
                ("stop", "postgresql.service"),
                ("stop", "authentik.service"),
                ("is-active", "--quiet", "authentik.service"),
                ("start", "authentik.service"),
                ("is-active", "--quiet", "postgresql.service"),
                ("start", "postgresql.service"),
            ],
        )

    def test_export_validate_and_diff_preserve_private_state_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public"
            public.mkdir(mode=0o750)
            (public / "settings.json").write_text('{"mode":"always"}\n', encoding="utf-8")
            sensitive = root / "secret.txt"
            sensitive.write_text("secret\n", encoding="utf-8")
            os.chmod(sensitive, 0o600)
            bundle = root / "state.tar.gz"
            registry = self.registry(public, sensitive, root / "missing")
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                manifest = state.export_bundle(bundle, include_sensitive=False)
                self.assertFalse(manifest["complete"])
                self.assertEqual(0o600, bundle.stat().st_mode & 0o777)
                validated = state.validate_bundle(bundle)
                self.assertEqual(state.SCHEMA_VERSION, validated["schemaVersion"])
                result, drift = state.compare_bundle(bundle)
                self.assertFalse(drift)
                self.assertEqual("indeterminate", result["result"])
                self.assertEqual(
                    "omitted-sensitive",
                    next(row["status"] for row in result["authorities"] if row["name"] == "sensitive"),
                )
                (root / "missing").write_text("unexpected", encoding="utf-8")
                result, drift = state.compare_bundle(bundle)
                self.assertTrue(drift)
                self.assertEqual(
                    "drift", next(row["status"] for row in result["authorities"] if row["name"] == "optional")
                )
                (root / "missing").unlink()
                (public / "settings.json").write_text('{"mode":"off"}\n', encoding="utf-8")
                result, drift = state.compare_bundle(bundle)
                self.assertTrue(drift)
                self.assertEqual(
                    "drift", next(row["status"] for row in result["authorities"] if row["name"] == "public")
                )

    def test_hash_path_detects_any_byte_change_including_line_endings_and_binary_data(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / "authority.conf"
            original = b"key=value\nother=one\n"
            path.write_bytes(original)
            baseline = state.hash_path(path)
            self.assertEqual(baseline, state.hash_path(path))
            # A state bundle must not ignore edits, even if they affect only
            # whitespace, line endings, or non-text data.
            for changed in (
                b"key=value\r\nother=one\n",
                b"key=value\nother=one   \n",
                b"key=value\nother=one\n\x00",
                b"key=value2\nother=one\n",
            ):
                with self.subTest(changed=changed):
                    path.write_bytes(changed)
                    self.assertNotEqual(baseline, state.hash_path(path))
            path.write_bytes(original)
            self.assertEqual(baseline, state.hash_path(path))

    def test_drift_and_restore_detect_exact_content_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public.txt"
            sensitive = root / "sensitive.txt"
            public.write_text("mode=one\n", encoding="utf-8")
            sensitive.write_text("secret=one\n", encoding="utf-8")
            bundle = root / "state.tar.gz"
            registry = self.registry(public, sensitive, root / "missing")
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                public.write_text("mode=two\n", encoding="utf-8")
                result, drift = state.compare_bundle(bundle)
                self.assertTrue(drift)
                self.assertEqual(
                    "drift", next(row["status"] for row in result["authorities"] if row["name"] == "public")
                )
                with (
                    mock.patch.object(state, "DEFAULT_ROLLBACK_ROOT", root / "rollbacks"),
                    mock.patch.object(
                        state,
                        "run_systemctl",
                        side_effect=lambda *args, **kwargs: self.completed(
                            1 if args[:2] == ("is-active", "--quiet") else 0
                        ),
                    ),
                ):
                    state.restore_bundle(
                        bundle,
                        confirm_host=socket.gethostname(),
                        allow_partial=False,
                        include_sensitive=True,
                    )
            self.assertEqual("mode=one\n", public.read_text(encoding="utf-8"))

    def test_compare_matches_a_file_authority_whose_name_differs_from_its_source(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public-config.txt"
            sensitive = root / "sensitive-config.txt"
            public.write_text("mode=one\n", encoding="utf-8")
            sensitive.write_text("secret=one\n", encoding="utf-8")
            bundle = root / "state.tar.gz"
            registry = self.registry(public, sensitive, root / "missing")
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                result, drift = state.compare_bundle(bundle)
            self.assertFalse(drift)
            self.assertEqual("match", next(row["status"] for row in result["authorities"] if row["name"] == "public"))

    def test_restore_skips_an_unchanged_authority_whose_mode_differs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public.txt"
            sensitive = root / "sensitive.txt"
            public.write_text("mode=one\n", encoding="utf-8")
            sensitive.write_text("secret=one\n", encoding="utf-8")
            bundle = root / "state.tar.gz"
            registry = self.registry(public, sensitive, root / "missing")
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                # Restore keeps the destination's local ownership/mode policy, so
                # a mode-only difference must not look like content drift.
                public.chmod(0o600)
                with (
                    mock.patch.object(state, "DEFAULT_ROLLBACK_ROOT", root / "rollbacks"),
                    mock.patch.object(
                        state,
                        "run_systemctl",
                        side_effect=lambda *args, **kwargs: self.completed(
                            1 if args[:2] == ("is-active", "--quiet") else 0
                        ),
                    ),
                ):
                    result = state.restore_bundle(
                        bundle,
                        confirm_host=socket.gethostname(),
                        allow_partial=False,
                        include_sensitive=True,
                    )
            self.assertTrue(result.get("skipped"), result)
            self.assertEqual("no drift", result.get("reason"))
            self.assertEqual("mode=one\n", public.read_text(encoding="utf-8"))
            self.assertEqual(0o600, public.stat().st_mode & 0o777)

    def test_restore_precheck_tolerates_non_state_errors_and_still_restores(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public.txt"
            sensitive = root / "sensitive.txt"
            public.write_text("bundle-public\n", encoding="utf-8")
            sensitive.write_text("bundle-sensitive\n", encoding="utf-8")
            bundle = root / "state.tar.gz"
            registry = self.registry(public, sensitive, root / "missing")
            real_entries = state.canonical_apply_entries
            calls = {"count": 0}

            def flaky_entries(manifest):
                calls["count"] += 1
                if calls["count"] == 1:
                    raise OSError("lstat failed during the drift pre-check")
                return real_entries(manifest)

            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                public.write_text("mutated-public\n", encoding="utf-8")
                sensitive.write_text("mutated-sensitive\n", encoding="utf-8")
                with (
                    mock.patch.object(state, "DEFAULT_ROLLBACK_ROOT", root / "rollbacks"),
                    mock.patch.object(state, "canonical_apply_entries", side_effect=flaky_entries),
                    mock.patch.object(
                        state,
                        "run_systemctl",
                        side_effect=lambda *args, **kwargs: self.completed(
                            1 if args[:2] == ("is-active", "--quiet") else 0
                        ),
                    ),
                ):
                    result = state.restore_bundle(
                        bundle,
                        confirm_host=socket.gethostname(),
                        allow_partial=False,
                        include_sensitive=True,
                    )
            self.assertGreater(calls["count"], 1)
            self.assertFalse(result.get("skipped"))
            self.assertEqual("bundle-public\n", public.read_text(encoding="utf-8"))
            self.assertEqual("bundle-sensitive\n", sensitive.read_text(encoding="utf-8"))

    def test_complete_bundle_restores_files_and_creates_rollback_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public.txt"
            sensitive = root / "sensitive.txt"
            public.write_text("original-public\n", encoding="utf-8")
            sensitive.write_text("original-sensitive\n", encoding="utf-8")
            os.chmod(public, 0o640)
            os.chmod(sensitive, 0o600)
            bundle = root / "state.tar.gz"
            registry = self.registry(public, sensitive, root / "missing")
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                manifest = state.export_bundle(bundle, include_sensitive=True)
                self.assertTrue(manifest["complete"])
                public.write_text("mutated-public\n", encoding="utf-8")
                sensitive.write_text("mutated-sensitive\n", encoding="utf-8")
                with (
                    mock.patch.object(state, "DEFAULT_ROLLBACK_ROOT", root / "rollbacks"),
                    mock.patch.object(
                        state,
                        "run_systemctl",
                        side_effect=lambda *args, **kwargs: self.completed(
                            1 if args[:2] == ("is-active", "--quiet") else 0
                        ),
                    ),
                ):
                    result = state.restore_bundle(
                        bundle,
                        confirm_host=socket.gethostname(),
                        allow_partial=False,
                        include_sensitive=True,
                    )
                self.assertEqual("original-public\n", public.read_text(encoding="utf-8"))
                self.assertEqual("original-sensitive\n", sensitive.read_text(encoding="utf-8"))
                self.assertEqual(0o640, public.stat().st_mode & 0o777)
                rollback = pathlib.Path(result["rollbackBundle"])
                self.assertTrue(rollback.is_file())
                with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                    rollback_manifest = state.validate_bundle(rollback)
                self.assertTrue(rollback_manifest["complete"])

    def test_restore_rolls_back_when_post_restore_activation_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public.txt"
            sensitive = root / "sensitive.txt"
            public.write_text("bundle\n", encoding="utf-8")
            sensitive.write_text("bundle-secret\n", encoding="utf-8")
            bundle = root / "state.tar.gz"
            registry = self.registry(public, sensitive, root / "missing")
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                public.write_text("pre-restore\n", encoding="utf-8")
                sensitive.write_text("pre-restore-secret\n", encoding="utf-8")
                calls = 0

                def systemctl(*args: str, **_kwargs: object) -> mock.Mock:
                    nonlocal calls
                    calls += 1
                    if args == ("daemon-reload",):
                        raise state.StateError("activation failed")
                    return self.completed(1 if args[:2] == ("is-active", "--quiet") else 0)

                with (
                    mock.patch.object(state, "DEFAULT_ROLLBACK_ROOT", root / "rollbacks"),
                    mock.patch.object(state, "run_systemctl", side_effect=systemctl),
                ):
                    with self.assertRaisesRegex(state.StateError, "activation failed"):
                        state.restore_bundle(
                            bundle,
                            confirm_host=socket.gethostname(),
                            allow_partial=False,
                            include_sensitive=True,
                        )
                self.assertGreater(calls, 2)
                self.assertEqual("pre-restore\n", public.read_text(encoding="utf-8"))
                self.assertEqual("pre-restore-secret\n", sensitive.read_text(encoding="utf-8"))

    def test_failed_quiesce_never_applies_data_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public.txt"
            secret = root / "secret.txt"
            public.write_text("original", encoding="utf-8")
            secret.write_text("secret", encoding="utf-8")
            bundle = root / "state.tar.gz"
            registry = self.registry(public, secret, root / "missing")
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                public.write_text("current", encoding="utf-8")
                with (
                    mock.patch.object(state, "DEFAULT_ROLLBACK_ROOT", root / "rollbacks"),
                    mock.patch.object(state, "stop_active_units", side_effect=state.StateError("stop failed")),
                    mock.patch.object(state, "restore_unit_state") as recover,
                    mock.patch.object(state, "apply_extracted") as mutate,
                    mock.patch.object(
                        state,
                        "run_systemctl",
                        side_effect=lambda *args, **kwargs: self.completed(
                            1 if args[:2] == ("is-active", "--quiet") else 0
                        ),
                    ),
                ):
                    with self.assertRaisesRegex(state.StateError, "stop failed"):
                        state.restore_bundle(
                            bundle,
                            confirm_host=socket.gethostname(),
                            allow_partial=False,
                            include_sensitive=True,
                        )
                recover.assert_called_once()
                mutate.assert_not_called()
                self.assertEqual(public.read_text(encoding="utf-8"), "current")

    def test_restore_requires_matching_host_and_sensitive_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public"
            sensitive = root / "sensitive"
            public.write_text("public", encoding="utf-8")
            sensitive.write_text("sensitive", encoding="utf-8")
            bundle = root / "state.tar.gz"
            registry = self.registry(public, sensitive, root / "missing")
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                with self.assertRaisesRegex(state.StateError, "hostname"):
                    state.restore_bundle(
                        bundle, confirm_host="not-this-host", allow_partial=False, include_sensitive=True
                    )
                with self.assertRaisesRegex(state.StateError, "include-sensitive"):
                    state.restore_bundle(
                        bundle, confirm_host=socket.gethostname(), allow_partial=False, include_sensitive=False
                    )

    def test_archive_member_names_reject_controls_and_filesystem_length_abuse(self) -> None:
        for raw in ["payload/\x00secret", "payload/line\nbreak", "payload/" + "a" * 256, "a" * 4097]:
            with self.subTest(raw=repr(raw)), self.assertRaisesRegex(state.StateError, "Unsafe bundle path"):
                state.safe_member_name(raw)

    def test_validate_rejects_path_traversal_and_source_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            malicious = root / "malicious.tar.gz"
            data = b"escape"
            with tarfile.open(malicious, "w:gz") as archive:
                member = tarfile.TarInfo("../escape")
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
            with self.assertRaisesRegex(state.StateError, "Unsafe bundle path"):
                state.validate_bundle(malicious)

            target = root / "target"
            target.write_text("value", encoding="utf-8")
            linked = root / "linked"
            linked.symlink_to(target)
            registry = json.dumps(
                [
                    {
                        "name": "linked",
                        "source": str(linked),
                        "kind": "path",
                        "sensitive": False,
                        "optional": False,
                        "restoreStrategy": "path-policy",
                        "owner": "root",
                        "group": "root",
                        "rootMode": "0750",
                    }
                ]
            )
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                with self.assertRaisesRegex(state.StateError, "symlink"):
                    state.export_bundle(root / "linked.tar.gz", include_sensitive=False)

    def test_validation_rejects_forged_completeness_and_missing_authorities(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public"
            sensitive = root / "sensitive"
            public.write_text("public", encoding="utf-8")
            sensitive.write_text("sensitive", encoding="utf-8")
            registry = self.registry(public, sensitive, root / "optional")
            bundle = root / "valid.tar.gz"
            environment = self.environment(registry)
            with mock.patch.dict(os.environ, environment, clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                extracted = root / "extracted"
                state.extract_bundle(bundle, extracted)
                manifest_path = extracted / state.BUNDLE_MANIFEST
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest["entries"] = []
                manifest["complete"] = True
                manifest["signature"] = state.sign_manifest(manifest)
                manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                forged = root / "forged.tar.gz"
                with tarfile.open(forged, "w:gz") as archive:
                    archive.add(manifest_path, arcname=state.BUNDLE_MANIFEST)
                    archive.add(extracted / state.PAYLOAD_ROOT, arcname=state.PAYLOAD_ROOT)
                with self.assertRaisesRegex(state.StateError, "exact authority set"):
                    state.validate_bundle(forged)

    def test_signed_bundle_rejects_manifest_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public"
            sensitive = root / "sensitive"
            public.write_text("public", encoding="utf-8")
            sensitive.write_text("sensitive", encoding="utf-8")
            signing_key = root / "signing-key"
            signing_key.write_text("ab" * 32 + "\n", encoding="utf-8")
            os.chmod(signing_key, 0o600)
            registry = self.registry(public, sensitive, root / "optional")
            environment = self.environment(registry) | {
                "NAS_STATE_ALLOW_UNSIGNED": "0",
                "NAS_STATE_SIGNING_KEY": str(signing_key),
            }
            bundle = root / "valid.tar.gz"
            with mock.patch.dict(os.environ, environment, clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                extracted = root / "extracted"
                state.extract_bundle(bundle, extracted)
                manifest_path = extracted / state.BUNDLE_MANIFEST
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest["complete"] = not manifest["complete"]
                manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                tampered = root / "tampered.tar.gz"
                with tarfile.open(tampered, "w:gz") as archive:
                    archive.add(manifest_path, arcname=state.BUNDLE_MANIFEST)
                    archive.add(extracted / state.PAYLOAD_ROOT, arcname=state.PAYLOAD_ROOT)
                with self.assertRaisesRegex(state.StateError, "signature verification failed"):
                    state.validate_bundle(tampered)

    def test_restore_absence_requires_explicit_policy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public"
            sensitive = root / "sensitive"
            optional = root / "optional"
            public.write_text("public", encoding="utf-8")
            sensitive.write_text("sensitive", encoding="utf-8")
            registry = self.registry(public, sensitive, optional)
            bundle = root / "state.tar.gz"
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                optional.write_text("appeared", encoding="utf-8")
                public.write_text("live-public", encoding="utf-8")
                sensitive.write_text("live-sensitive", encoding="utf-8")
                with (
                    mock.patch.object(state, "DEFAULT_ROLLBACK_ROOT", root / "rollbacks"),
                    mock.patch.object(state, "apply_extracted", wraps=state.apply_extracted) as apply_spy,
                    # Quiescing a unit can already mutate live state (stopping
                    # the firewall flushes its rules), so the conflict must be
                    # rejected while the runtime is untouched.
                    mock.patch.object(state, "stop_active_units") as stop_spy,
                    mock.patch.object(
                        state,
                        "run_systemctl",
                        side_effect=lambda *args, **kwargs: self.completed(
                            1 if args[:2] == ("is-active", "--quiet") else 0
                        ),
                    ),
                ):
                    with self.assertRaisesRegex(state.StateError, "restore-absence"):
                        state.restore_bundle(
                            bundle,
                            confirm_host=socket.gethostname(),
                            allow_partial=False,
                            include_sensitive=True,
                        )
                apply_spy.assert_not_called()
                stop_spy.assert_not_called()
                self.assertTrue(optional.exists())
                self.assertEqual(public.read_text(encoding="utf-8"), "live-public")
                self.assertEqual(sensitive.read_text(encoding="utf-8"), "live-sensitive")
                self.assertEqual(
                    json.loads(state.RESTORE_JOURNAL.read_text(encoding="utf-8"))["status"],
                    "failed-before-apply",
                )

    def test_restore_preserves_existing_subpath_modes_instead_of_flattening_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            source = root / "source"
            destination = root / "destination"
            source.mkdir(mode=0o755)
            destination.mkdir(mode=0o750)
            (source / "private.txt").write_text("restored", encoding="utf-8")
            (source / "public.txt").write_text("restored", encoding="utf-8")
            (destination / "private.txt").write_text("old", encoding="utf-8")
            (destination / "public.txt").write_text("old", encoding="utf-8")
            os.chmod(source / "private.txt", 0o644)
            os.chmod(source / "public.txt", 0o600)
            os.chmod(destination / "private.txt", 0o600)
            os.chmod(destination / "public.txt", 0o640)
            authority = state.Authority("tree", str(destination), sensitive=False)
            state.restore_path(source, destination, authority)
            self.assertEqual((destination / "private.txt").stat().st_mode & 0o777, 0o600)
            self.assertEqual((destination / "public.txt").stat().st_mode & 0o777, 0o640)
            self.assertEqual(destination.stat().st_mode & 0o777, 0o750)

    def test_restore_to_absent_authority_uses_registry_owned_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            source = root / "source"
            destination = root / "missing-destination"
            source.mkdir()
            (source / "state.db").write_text("payload", encoding="utf-8")
            authority = state.Authority(
                "service-state",
                str(destination),
                sensitive=True,
                owner="service-user",
                group="service-group",
                rootMode="0710",
            )
            fake_user = mock.Mock(pw_uid=1234)
            fake_group = mock.Mock(gr_gid=2345)
            helper_enabled = bool(os.environ.get("NAS_STATE_IO"))
            with (
                mock.patch.object(state.pwd, "getpwnam", return_value=fake_user),
                mock.patch.object(state.grp, "getgrnam", return_value=fake_group),
                mock.patch.object(state.os, "geteuid", return_value=0),
                mock.patch.object(state.os, "chown") as chown,
                mock.patch.object(state, "run_state_io", wraps=state.run_state_io) as run_state_io,
            ):
                state.restore_path(source, destination, authority)
            self.assertTrue(destination.is_dir())
            self.assertEqual(destination.stat().st_mode & 0o777, 0o710)
            if helper_enabled:
                policy = json.loads(run_state_io.call_args.kwargs["payload"])
                self.assertEqual((policy["uid"], policy["gid"]), (1234, 2345))
            else:
                self.assertTrue(any(call.args[1:3] == (1234, 2345) for call in chown.call_args_list))

    def test_quiesce_failure_restarts_units_already_stopped(self) -> None:
        calls: list[tuple[str, str]] = []

        def systemctl(action: str, unit: str, **_kwargs: object) -> mock.Mock:
            calls.append((action, unit))
            if (action, unit) == ("stop", "one.service"):
                raise state.StateError("stop failed")
            return self.completed()

        snapshot = {"one.service": True, "two.service": True}
        with mock.patch.object(state, "run_systemctl", side_effect=systemctl):
            with self.assertRaisesRegex(state.StateError, "stop failed"):
                state.stop_active_units(snapshot)
        self.assertEqual(
            calls,
            [("stop", "two.service"), ("stop", "one.service"), ("start", "one.service"), ("start", "two.service")],
        )

    def test_quiesce_failure_restores_the_unit_whose_stop_partially_succeeded(self) -> None:
        snapshot = {"unattempted.service": True, "one.service": True, "two.service": True, "inactive.service": False}
        active = dict(snapshot)
        error = state.StateError("stop acknowledgement failed")
        calls: list[tuple[str, str]] = []

        def systemctl(action: str, unit: str, **_kwargs: object) -> mock.Mock:
            calls.append((action, unit))
            active[unit] = action == "start"
            if (action, unit) == ("stop", "one.service"):
                raise error
            return self.completed()

        with mock.patch.object(state, "run_systemctl", side_effect=systemctl):
            with self.assertRaises(state.StateError) as raised:
                state.stop_active_units(snapshot)
        self.assertIs(raised.exception, error)
        self.assertEqual(active, snapshot)
        self.assertEqual(
            calls,
            [("stop", "two.service"), ("stop", "one.service"), ("start", "one.service"), ("start", "two.service")],
        )

    def test_quiesce_recovery_attempts_every_affected_unit_and_retains_both_failures(self) -> None:
        original = state.StateError("stop acknowledgement failed")
        calls: list[tuple[str, str]] = []

        def systemctl(action: str, unit: str, **_kwargs: object) -> mock.Mock:
            calls.append((action, unit))
            if action == "start":
                raise state.StateError(f"{unit} recovery failed")
            if unit == "one.service":
                raise original
            return self.completed()

        with mock.patch.object(state, "run_systemctl", side_effect=systemctl):
            with self.assertRaises(state.StateError) as raised:
                state.stop_active_units({"one.service": True, "two.service": True})
        self.assertIs(raised.exception.__cause__, original)
        self.assertIn("one.service recovery failed", str(raised.exception))
        self.assertIn("two.service recovery failed", str(raised.exception))
        self.assertEqual(calls[-2:], [("start", "one.service"), ("start", "two.service")])

    def test_unit_recovery_aggregates_failures_and_recovers_later_units(self) -> None:
        snapshot = {
            "start-one.service": True,
            "stop-one.service": False,
            "start-two.service": True,
            "stop-two.service": False,
            "later-start.service": True,
            "later-stop.service": False,
            "already-active.service": True,
            "already-inactive.service": False,
        }
        active = {unit: not desired for unit, desired in snapshot.items()}
        active["already-active.service"] = True
        active["already-inactive.service"] = False
        failures = set(list(snapshot)[:4])
        calls = []

        def systemctl(*args, **kwargs):
            calls.append(args)
            unit = args[-1]
            if args[0] == "is-active":
                return self.completed(0 if active[unit] else 3)
            if unit in failures:
                raise state.StateError("injected failure")
            active[unit] = args[0] == "start"
            return self.completed()

        with mock.patch.object(state, "run_systemctl", side_effect=systemctl):
            with self.assertRaises(state.StateError) as raised:
                state.restore_unit_state(snapshot)
            for unit in failures:
                action = "start" if snapshot[unit] else "stop"
                self.assertIn(f"{action} {unit}", str(raised.exception))
            self.assertEqual([c[-1] for c in calls if c[0] == "is-active"], list(snapshot))
            self.assertTrue(active["later-start.service"])
            self.assertFalse(active["later-stop.service"])
            self.assertNotIn(("start", "already-active.service"), calls)
            self.assertNotIn(("stop", "already-inactive.service"), calls)
            failures.clear()
            state.restore_unit_state(snapshot)
        self.assertEqual(active, snapshot)

    def test_unit_recovery_reports_observation_and_action_failures_in_snapshot_order(self) -> None:
        snapshot = {
            "observe-active.service": True,
            "start.service": True,
            "observe-inactive.service": False,
            "stop.service": False,
            "later-active.service": True,
            "later-inactive.service": False,
        }
        active = {unit: not desired for unit, desired in snapshot.items()}
        failures = {
            ("is-active", "observe-active.service"): OSError("query unavailable"),
            ("start", "start.service"): state.StateError("start rejected"),
            ("is-active", "observe-inactive.service"): state.StateError("query timed out"),
            ("stop", "stop.service"): state.StateError("stop rejected"),
        }
        calls = []

        def systemctl(*args, **kwargs):
            calls.append(args)
            action, unit = args[0], args[-1]
            if (action, unit) in failures:
                raise failures[action, unit]
            if action == "is-active":
                return self.completed(0 if active[unit] else 3)
            active[unit] = action == "start"
            return self.completed()

        with mock.patch.object(state, "run_systemctl", side_effect=systemctl):
            with self.assertRaises(state.StateError) as raised:
                state.restore_unit_state(snapshot)
            self.assertEqual([call[-1] for call in calls if call[0] == "is-active"], list(snapshot))
            self.assertNotIn(("start", "observe-active.service"), calls)
            self.assertNotIn(("stop", "observe-inactive.service"), calls)
            self.assertTrue(active["later-active.service"])
            self.assertFalse(active["later-inactive.service"])
            self.assertEqual(
                str(raised.exception),
                "Service state recovery failed: "
                "is-active observe-active.service: query unavailable; "
                "start start.service: start rejected; "
                "is-active observe-inactive.service: query timed out; "
                "stop stop.service: stop rejected",
            )
            failures.clear()
            state.restore_unit_state(snapshot)
        self.assertEqual(active, snapshot)

    def test_export_cleanup_retains_primary_error_and_attempts_every_unit(self) -> None:
        for primary in (None, state.StateError("database preparation failed")):
            with self.subTest(primary=primary):
                calls = []

                def systemctl(*args, **kwargs):
                    calls.append(args)
                    if args[0] == "is-active":
                        return self.completed(3)
                    if args[0] == "start":
                        raise state.StateError("restart failed")
                    return self.completed()

                with (
                    mock.patch.dict(os.environ, self.environment("[]")),
                    mock.patch.object(state, "require_root"),
                    mock.patch.object(state, "authorities", return_value=()),
                    mock.patch.object(state, "export_quiesce_units", return_value=("one.service", "two.service")),
                    mock.patch.object(
                        state, "capture_unit_state", return_value={"one.service": True, "two.service": True}
                    ),
                    mock.patch.object(state, "prepare_database_export", side_effect=primary),
                    mock.patch.object(state, "run_systemctl", side_effect=systemctl),
                ):
                    with self.assertRaises(state.StateError) as raised:
                        state.export_bundle(
                            pathlib.Path(self.temporary.name) / "bundle.tar.gz", include_sensitive=True, quiesce=True
                        )
                for unit in ("one.service", "two.service"):
                    self.assertIn(("start", unit), calls)
                    self.assertIn(unit, str(raised.exception))
                if primary:
                    self.assertIn(str(primary), str(raised.exception))
                    self.assertIs(raised.exception.__cause__, primary)
                else:
                    self.assertTrue((pathlib.Path(self.temporary.name) / "bundle.tar.gz").is_file())

    def test_restore_recovery_failures_retain_primary_context(self) -> None:
        root = pathlib.Path(self.temporary.name)
        public = root / "public"
        public.write_text("saved")
        registry = json.dumps(json.loads(self.registry(public, root / "secret", root / "missing"))[:1])
        bundle = root / "bundle.tar.gz"
        snapshot = {"one.service": True, "two.service": True, "later.service": True}
        with mock.patch.dict(os.environ, self.environment(registry)):
            state.export_bundle(bundle, include_sensitive=False)
            public.write_text("current")
            for phase in ("preparation", "rollback"):
                with (
                    self.subTest(phase=phase),
                    tempfile.TemporaryDirectory() as phase_temp,
                    mock.patch.object(state, "RESTORE_JOURNAL", pathlib.Path(phase_temp) / "restore-operation.json"),
                ):
                    primary = state.StateError(f"{phase} primary failure")
                    calls = []

                    def systemctl(*args, **kwargs):
                        calls.append(args)
                        if args[0] == "is-active":
                            return self.completed(3)
                        if args[0] == "start" and args[1] != "later.service":
                            raise state.StateError("restart failed")
                        return self.completed()

                    with (
                        mock.patch.object(state, "capture_unit_state", return_value=snapshot),
                        mock.patch.object(state, "stop_active_units"),
                        mock.patch.object(state, "run_systemctl", side_effect=systemctl),
                        mock.patch.object(
                            state,
                            "export_bundle",
                            wraps=state.export_bundle,
                            side_effect=primary if phase == "preparation" else None,
                        ),
                        mock.patch.object(state, "apply_extracted", side_effect=[primary, None]),
                    ):
                        with self.assertRaises(state.StateError) as raised:
                            state.restore_bundle(
                                bundle, confirm_host=socket.gethostname(), allow_partial=False, include_sensitive=False
                            )
                    self.assertIn(str(primary), str(raised.exception))
                    self.assertIs(raised.exception.__cause__, primary)
                    for unit in snapshot:
                        self.assertIn(("start", unit), calls)
                    journal = json.loads(state.RESTORE_JOURNAL.read_text())
                    self.assertEqual(journal["status"], "manual-recovery-required")
                    self.assertEqual(journal["primaryError"], str(primary))
                    self.assertLess(
                        journal["rollbackError"].index("one.service"), journal["rollbackError"].index("two.service")
                    )
                    if phase == "rollback":
                        self.assertEqual(journal["unitSnapshot"], snapshot)
                        self.assertTrue(pathlib.Path(journal["rollbackBundle"]).is_file())

    def test_restore_units_honors_generated_profile_list(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"NAS_STATE_RESTORE_UNITS_JSON": '["nas-protected-services.target","NetworkManager.service"]'},
            clear=False,
        ):
            self.assertEqual(
                state.restore_units(),
                ("nas-protected-services.target", "NetworkManager.service"),
            )

    def test_runtime_consumers_are_started_before_reload(self) -> None:
        calls: list[tuple[str, ...]] = []
        active = {"NetworkManager.service": False, "firewalld.service": False}

        def systemctl(*args: str, **_kwargs: object) -> mock.Mock:
            calls.append(tuple(args))
            if args[:2] == ("is-active", "--quiet"):
                unit = args[2]
                return self.completed(0 if active.get(unit, False) else 1)
            if args[0] == "start":
                active[args[1]] = True
            return self.completed()

        snapshot = {
            "nas-protected-services.target": False,
            "NetworkManager.service": True,
            "firewalld.service": True,
        }
        process_calls: list[tuple[str, ...]] = []
        with (
            mock.patch.object(state, "run_systemctl", side_effect=systemctl),
            mock.patch.object(
                state,
                "run_process",
                side_effect=lambda command, **_kwargs: process_calls.append(tuple(command)) or self.completed(),
            ),
        ):
            state.reapply_runtime_consumers(snapshot)

        self.assertLess(
            calls.index(("start", "NetworkManager.service")), calls.index(("reload", "NetworkManager.service"))
        )
        self.assertLess(calls.index(("start", "firewalld.service")), calls.index(("reload", "firewalld.service")))
        self.assertEqual(process_calls, [("nmcli", "connection", "reload")])

    def test_runtime_consumer_reapply_fails_if_network_profiles_cannot_reload(self) -> None:
        snapshot = {"NetworkManager.service": True}

        def systemctl(*args: str, **_kwargs: object) -> mock.Mock:
            if args[:2] == ("is-active", "--quiet"):
                return self.completed()
            return self.completed()

        with (
            mock.patch.object(state, "run_systemctl", side_effect=systemctl),
            mock.patch.object(state, "run_process", return_value=self.completed(returncode=1)),
        ):
            with self.assertRaisesRegex(state.StateError, "connection profile reload failed"):
                state.reapply_runtime_consumers(snapshot)

    def test_export_refuses_bundle_above_restore_expansion_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public"
            public.write_bytes(b"x" * 4096)
            sensitive = root / "sensitive"
            sensitive.write_text("secret", encoding="utf-8")
            registry = self.registry(public, sensitive, root / "missing")
            with (
                mock.patch.dict(os.environ, self.environment(registry), clear=False),
                mock.patch.object(state, "MAX_ARCHIVE_BYTES", 1024),
            ):
                with self.assertRaisesRegex(state.StateError, "extraction size limit"):
                    state.export_bundle(root / "too-large.tar.gz", include_sensitive=True)
            self.assertFalse((root / "too-large.tar.gz").exists())

    def test_installed_state_registry_fails_closed_when_generated_registry_is_missing(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"NAS_STATE_REGISTRY_FILE": ""},
            clear=True,
        ):
            with self.assertRaisesRegex(state.StateError, "required"):
                state.authorities()

    def test_registry_schema_validation_and_duplicate_authorities_fail_closed(self) -> None:
        valid = {
            "name": "ok",
            "source": "/x",
            "kind": "path",
            "sensitive": False,
            "optional": False,
            "restoreStrategy": "path-policy",
            "owner": "root",
            "group": "root",
            "rootMode": "0750",
        }
        invalid_rows = [
            ({"NAS_STATE_REGISTRY_JSON": "not-json"}, "invalid JSON"),
            ({"NAS_STATE_REGISTRY_JSON": "{}"}, "must be an array"),
            ({"NAS_STATE_REGISTRY_JSON": "[1]"}, "must be an object"),
            ({"NAS_STATE_REGISTRY_JSON": json.dumps([{"name": "bad"}])}, "fields must exactly"),
            ({"NAS_STATE_REGISTRY_JSON": json.dumps([{**valid, "name": "BAD"}])}, "name is invalid"),
            ({"NAS_STATE_REGISTRY_JSON": json.dumps([{**valid, "source": ""}])}, "invalid source"),
            ({"NAS_STATE_REGISTRY_JSON": json.dumps([{**valid, "kind": "other"}])}, "invalid kind"),
            ({"NAS_STATE_REGISTRY_JSON": json.dumps([{**valid, "sensitive": "no"}])}, "invalid boolean"),
            ({"NAS_STATE_REGISTRY_JSON": json.dumps([{**valid, "owner": None}])}, "requires an owner"),
            ({"NAS_STATE_REGISTRY_JSON": json.dumps([{**valid, "rootMode": "755"}])}, "invalid root mode"),
            (
                {"NAS_STATE_REGISTRY_JSON": json.dumps([{**valid, "restoreStrategy": "raw-copy"}])},
                "invalid restore strategy",
            ),
        ]
        for environment, message in invalid_rows:
            with self.subTest(message=message), mock.patch.dict(os.environ, environment, clear=True):
                with self.assertRaisesRegex(state.StateError, message):
                    state.authorities()

        row = {**valid, "name": "same"}
        with mock.patch.dict(os.environ, {"NAS_STATE_REGISTRY_JSON": json.dumps([row, row])}, clear=True):
            with self.assertRaisesRegex(state.StateError, "must be unique"):
                state.authorities()

        with tempfile.TemporaryDirectory() as temporary:
            registry = pathlib.Path(temporary) / "registry.json"
            registry.write_text("broken", encoding="utf-8")
            with mock.patch.dict(os.environ, {"NAS_STATE_REGISTRY_FILE": str(registry)}, clear=True):
                with self.assertRaisesRegex(state.StateError, "Invalid state registry file"):
                    state.authorities()

    def test_process_and_database_command_boundaries(self) -> None:
        with mock.patch.object(state, "COMMAND_OUTPUT_LIMIT", 8):
            result = state.run_process(
                [
                    sys.executable,
                    "-c",
                    "import sys; sys.stdout.write('abcdefghijk'); sys.stderr.write('stderr-value')",
                ],
                timeout=4,
            )
        self.assertTrue(result.stdout.endswith("[output truncated]"))
        self.assertTrue(result.stderr.endswith("[output truncated]"))

        with self.assertRaisesRegex(state.StateError, "Command timed out"):
            state.run_process([sys.executable, "-c", "import time; time.sleep(2)"], timeout=0.05)

        with tempfile.TemporaryDirectory() as temporary:
            marker = pathlib.Path(temporary) / "descendant-survived"
            program = (
                "import subprocess,sys,time; "
                "subprocess.Popen([sys.executable,'-c',"
                + repr(
                    "import pathlib,time; time.sleep(0.3); pathlib.Path(" + repr(str(marker)) + ").write_text('bad')"
                )
                + "]); time.sleep(5)"
            )
            with self.assertRaisesRegex(state.StateError, "Command timed out"):
                state.run_process([sys.executable, "-c", program], timeout=0.05)
            __import__("time").sleep(0.5)
            self.assertFalse(marker.exists(), "timed-out subprocess descendant escaped its process group")

        self.assertEqual(
            state.database_command("UNSET_COMMAND", ["tool", "{file}"], "{file}", "/tmp/value"),
            ["tool", "/tmp/value"],
        )
        with mock.patch.dict(os.environ, {"TEST_DATABASE_COMMAND": "not-json"}, clear=True):
            with self.assertRaisesRegex(state.StateError, "JSON command array"):
                state.database_command("TEST_DATABASE_COMMAND", ["x"], "{x}", "value")
        with mock.patch.dict(os.environ, {"TEST_DATABASE_COMMAND": "[]"}, clear=True):
            with self.assertRaisesRegex(state.StateError, "nonempty JSON command array"):
                state.database_command("TEST_DATABASE_COMMAND", ["x"], "{x}", "value")

    def test_process_stdin_payload_cannot_block_timeout_or_leak_the_pipe(self) -> None:
        payload = b"x" * (8 * 1024 * 1024)
        started = __import__("time").monotonic()
        with self.assertRaisesRegex(state.StateError, "Command timed out"):
            state.run_process(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                timeout=0.2,
                input=payload,
            )
        self.assertLess(__import__("time").monotonic() - started, 4)

        # A child that exits before reading the payload must not leak the pipe.
        result = state.run_process([sys.executable, "-c", "raise SystemExit(3)"], timeout=4, input=payload)
        self.assertEqual(result.returncode, 3)

    def test_database_dump_streams_into_root_opened_private_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            private = root / "private"
            private.mkdir(mode=0o700)
            target = private / "authentik.pgdump"
            command = json.dumps(
                [
                    sys.executable,
                    "-c",
                    ("import sys; assert sys.argv[1] == '/dev/stdout'; sys.stdout.buffer.write(b'PGDMPfixture')"),
                    "{output}",
                ]
            )

            with mock.patch.dict(os.environ, {"NAS_STATE_PG_DUMP_COMMAND": command}, clear=False):
                state.dump_database(target)

            self.assertEqual(target.read_bytes(), b"PGDMPfixture")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_database_export_restarts_snapshotted_postgresql_after_application_quiesce(self) -> None:
        registry = (state.Authority("authentik-database", "postgresql://authentik", kind="database"),)
        snapshot = {"authentik.service": True, "postgresql.service": True}

        with mock.patch.object(state, "run_systemctl", return_value=self.completed()) as systemctl:
            state.prepare_database_export(registry, snapshot)

        systemctl.assert_called_once_with("start", "postgresql.service")

    def test_dynamic_export_quiesce_snapshots_database_and_identity_proxy_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            effective = pathlib.Path(temporary) / "effective.json"
            effective.write_text(
                json.dumps({"services": {}, "derived": {"runtime": {}}}),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"NAS_V2_EFFECTIVE": str(effective)}, clear=False):
                units = state.export_quiesce_units()

        self.assertIn("postgresql.service", units)
        self.assertIn("nas-authentik-proxy-outpost.service", units)

    def test_database_verification_failure_requiesces_writers_before_rollback(self) -> None:
        """A database digest mismatch after restore must still roll back with quiesced writers.

        Path verification alone cannot catch a database authority that was restored
        from a stale dump, so the post-restore pass re-hashes the database and the
        rollback re-applies the pre-restore bundle while the quiesced units are
        brought back.
        """

        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public.txt"
            sensitive = root / "sensitive.txt"
            public.write_text("bundle-public\n", encoding="utf-8")
            sensitive.write_text("bundle-sensitive\n", encoding="utf-8")
            bundle = root / "state.tar.gz"
            registry = json.loads(self.registry(public, sensitive, root / "missing"))
            registry.append(
                {
                    "name": "authentik-database",
                    "source": "postgresql://authentik",
                    "kind": "database",
                    "sensitive": True,
                    "optional": False,
                    "restoreStrategy": "database-native",
                    "owner": None,
                    "group": None,
                    "rootMode": None,
                }
            )
            digests = iter(["a" * 64, "b" * 64, "b" * 64])

            def comparison_digest() -> str:
                # export, restore drift check, post-restore verification, rollback export
                return next(digests, "c" * 64)

            def fake_dump(target: pathlib.Path) -> None:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("-- dump\n", encoding="utf-8")

            def fake_systemctl(*args: object, **kwargs: object) -> mock.Mock:
                if args[:2] == ("is-active", "--quiet"):
                    unit = args[2] if len(args) > 2 else ""
                    return self.completed(0 if unit in {"postgresql.service", "firewalld.service"} else 1)
                return self.completed(0)

            with mock.patch.dict(os.environ, self.environment(json.dumps(registry)), clear=False):
                with (
                    mock.patch.object(state, "dump_database", side_effect=fake_dump),
                    mock.patch.object(state, "database_comparison_digest", side_effect=comparison_digest),
                ):
                    state.export_bundle(bundle, include_sensitive=True)
                public.write_text("pre-restore-public\n", encoding="utf-8")
                sensitive.write_text("pre-restore-sensitive\n", encoding="utf-8")
                journal = root / "journal.json"
                events: list[str] = []
                original_apply = state.apply_extracted
                original_reapply = state.reapply_runtime_consumers

                def tracking_apply(
                    staging: pathlib.Path, manifest: dict[str, Any], *, restore_absence: bool = False
                ) -> None:
                    events.append("rollback-apply" if restore_absence else "forward-apply")
                    original_apply(staging, manifest, restore_absence=restore_absence)

                def tracking_restore_database(payload: pathlib.Path) -> None:
                    events.append("restore-database")

                def tracking_reapply(snapshot: Mapping[str, bool]) -> None:
                    events.append("reapply-runtime-consumers")
                    original_reapply(snapshot)

                def tracking_stop(_snapshot: Mapping[str, bool]) -> None:
                    events.append("stop-writers")

                with (
                    mock.patch.object(state, "DEFAULT_ROLLBACK_ROOT", root / "rollbacks"),
                    mock.patch.object(state, "RESTORE_JOURNAL", journal),
                    mock.patch.object(state, "dump_database", side_effect=fake_dump),
                    mock.patch.object(state, "database_comparison_digest", side_effect=comparison_digest),
                    mock.patch.object(state, "restore_database", side_effect=tracking_restore_database),
                    mock.patch.object(state, "apply_extracted", side_effect=tracking_apply),
                    mock.patch.object(state, "reapply_runtime_consumers", side_effect=tracking_reapply),
                    mock.patch.object(state, "stop_active_units", side_effect=tracking_stop),
                    mock.patch.object(state, "run_systemctl", side_effect=fake_systemctl),
                ):
                    with self.assertRaisesRegex(
                        state.StateError, "Post-restore validation failed for authentik-database"
                    ):
                        state.restore_bundle(
                            bundle,
                            confirm_host=socket.gethostname(),
                            allow_partial=False,
                            include_sensitive=True,
                        )

                # Forward apply, database restore, then the rollback re-applies and
                # restarts the runtime consumers of the restored files.
                self.assertEqual(
                    [
                        "stop-writers",
                        "forward-apply",
                        "restore-database",
                        "stop-writers",
                        "rollback-apply",
                        "restore-database",
                        "reapply-runtime-consumers",
                    ],
                    events,
                    "rollback must re-quiesce writers before it applies bundle data",
                )
                self.assertEqual("pre-restore-public\n", public.read_text(encoding="utf-8"))
                self.assertEqual("pre-restore-sensitive\n", sensitive.read_text(encoding="utf-8"))
                data = json.loads(journal.read_text(encoding="utf-8"))
                self.assertEqual("failed-rolled-back", data.get("status"))
                # The database restore ran while the writers were quiesced; the
                # rollback stopped them again before overwriting restored data.
                self.assertNotIn("firewalld.service", data["unitSnapshot"])
                self.assertIn("nas-protected-services.target", data["unitSnapshot"])

    def test_rollback_snapshot_captured_before_quiesce(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public.txt"
            sensitive = root / "sensitive.txt"
            public.write_text("original-public\n", encoding="utf-8")
            sensitive.write_text("original-sensitive\n", encoding="utf-8")
            bundle = root / "state.tar.gz"
            registry = self.registry(public, sensitive, root / "missing")
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                public.write_text("mutated-public\n", encoding="utf-8")
                journal = root / "journal.json"
                call_order: list[str] = []
                quiesce_args: list[bool | None] = []
                original_export = state.export_bundle
                original_stop = state.stop_active_units

                def tracking_export(output: pathlib.Path, *, include_sensitive: bool, quiesce: bool | None = None):
                    call_order.append("export")
                    quiesce_args.append(quiesce)
                    return original_export(output, include_sensitive=include_sensitive, quiesce=quiesce)

                def tracking_stop(snapshot):
                    call_order.append("stop")
                    return original_stop(snapshot)

                with (
                    mock.patch.object(state, "DEFAULT_ROLLBACK_ROOT", root / "rollbacks"),
                    mock.patch.object(state, "RESTORE_JOURNAL", journal),
                    mock.patch.object(state, "export_bundle", side_effect=tracking_export),
                    mock.patch.object(state, "stop_active_units", side_effect=tracking_stop),
                    mock.patch.object(
                        state,
                        "run_systemctl",
                        side_effect=lambda *args, **kwargs: self.completed(
                            1 if args[:2] == ("is-active", "--quiet") else 0
                        ),
                    ),
                ):
                    state.restore_bundle(
                        bundle,
                        confirm_host=socket.gethostname(),
                        allow_partial=False,
                        include_sensitive=True,
                    )
                self.assertIn("export", call_order)
                self.assertIn("stop", call_order)
                self.assertLess(call_order.index("export"), call_order.index("stop"))
                self.assertIn(False, quiesce_args)

    def test_rollback_logs_apply_after_quiesce_before_rollback_writes(self) -> None:
        # Wrap apply_extracted to label the forward and rollback passes separately,
        # so the test proves that quiescing (stop-writers) happens before both the
        # forward and the rollback apply write restored data.
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            public = root / "public.txt"
            sensitive = root / "sensitive.txt"
            public.write_text("bundle-public\n", encoding="utf-8")
            sensitive.write_text("bundle-sensitive\n", encoding="utf-8")
            bundle = root / "state.tar.gz"
            registry = self.registry(public, sensitive, root / "missing")
            with mock.patch.dict(os.environ, self.environment(registry), clear=False):
                state.export_bundle(bundle, include_sensitive=True)
                public.write_text("mutated-public\n", encoding="utf-8")

                events: list[str] = []
                original_stop = state.stop_active_units
                original_apply = state.apply_extracted
                original_reapply = state.reapply_runtime_consumers

                def record_stop(snapshot: Mapping[str, bool]) -> None:
                    events.append("stop-writers")
                    return original_stop(snapshot)

                def record_apply(
                    staging: pathlib.Path, manifest: dict[str, Any], *, restore_absence: bool = False
                ) -> None:
                    events.append("rollback-apply" if restore_absence else "forward-apply")
                    return original_apply(staging, manifest, restore_absence=restore_absence)

                def failing_verify(staging: pathlib.Path, manifest: dict[str, Any]) -> None:
                    raise state.StateError("digest mismatch")

                def record_reapply(snapshot: Mapping[str, bool]) -> None:
                    events.append("restart-writers")
                    return original_reapply(snapshot)

                with (
                    mock.patch.object(state, "DEFAULT_ROLLBACK_ROOT", root / "rollbacks"),
                    mock.patch.object(state, "stop_active_units", side_effect=record_stop),
                    mock.patch.object(state, "apply_extracted", side_effect=record_apply),
                    mock.patch.object(state, "verify_restored_state", side_effect=failing_verify),
                    mock.patch.object(state, "reapply_runtime_consumers", side_effect=record_reapply),
                    mock.patch.object(
                        state,
                        "run_systemctl",
                        side_effect=lambda *args, **kwargs: self.completed(
                            1 if args[:2] == ("is-active", "--quiet") else 0
                        ),
                    ),
                ):
                    with self.assertRaisesRegex(state.StateError, "digest mismatch"):
                        state.restore_bundle(
                            bundle,
                            confirm_host=socket.gethostname(),
                            allow_partial=False,
                            include_sensitive=True,
                        )
                # Every quiesce event must precede both apply passes, including the
                # rollback pass: a rollback that writes restored data before the
                # writers are stopped would be an ordering regression.
                quiesce_idxs = [index for index, event in enumerate(events) if event == "stop-writers"]
                self.assertTrue(quiesce_idxs, events)
                forward_idx = events.index("forward-apply")
                rollback_idx = events.index("rollback-apply")
                self.assertGreater(forward_idx, quiesce_idxs[0], events)
                self.assertGreater(rollback_idx, max(quiesce_idxs), events)
                self.assertLess(forward_idx, rollback_idx, events)


class AuthorityCopySymlinkRaceTests(unittest.TestCase):
    """The service owning an authority can swap entries while root copies it."""

    def make_authority(self, root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
        authority = root / "service" / "user.d"
        (authority / "nested").mkdir(parents=True)
        (authority / "a.conf").write_text("public\n", encoding="utf-8")
        (authority / "nested" / "b.conf").write_text("public\n", encoding="utf-8")
        secret = root / "root-only-secret"
        secret.write_text("ROOT-ONLY-SECRET\n", encoding="utf-8")
        return authority, secret

    def test_entry_swapped_for_symlink_after_listing_is_refused(self) -> None:
        real_listdir = os.listdir
        for victim in ("a.conf", "nested"):
            with self.subTest(victim=victim), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                authority, secret = self.make_authority(root)
                swapped = False

                def racing_listdir(path: Any) -> list[str]:
                    nonlocal swapped
                    names = real_listdir(path)
                    if not swapped and victim in names:
                        swapped = True
                        target = authority / victim
                        if target.is_dir():
                            (target / "b.conf").unlink()
                            target.rmdir()
                        else:
                            target.unlink()
                        target.symlink_to(secret if victim == "a.conf" else root)
                    return names

                output = root / "copy"
                with mock.patch.object(state.os, "listdir", racing_listdir):
                    with self.assertRaises(state.StateError):
                        state.copy_authority(authority, output)
                self.assertTrue(swapped)
                copied = [path.read_text(encoding="utf-8") for path in output.rglob("*") if path.is_file()]
                self.assertNotIn("ROOT-ONLY-SECRET\n", copied)

    def test_authority_replaced_by_symlink_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            authority, secret = self.make_authority(root)
            replacement = root / "service" / "user.d.old"
            authority.rename(replacement)
            authority.symlink_to(secret.parent)
            with self.assertRaises(state.StateError):
                state.copy_authority(authority, root / "copy")
            self.assertFalse((root / "copy").exists())

    def test_trusted_parent_link_target_is_walked_with_the_same_checks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            secret = root / "secret-dir"
            (secret / "user.d").mkdir(parents=True)
            (secret / "user.d" / "x.conf").write_text("ROOT-ONLY-SECRET\n", encoding="utf-8")
            writable = root / "service-writable"
            writable.mkdir()
            os.chmod(writable, 0o777)
            # The service replaced a component of the trusted link's target.
            (writable / "data").symlink_to(secret)
            (root / "trusted-link").symlink_to(writable / "data")
            with self.assertRaisesRegex(state.StateError, "untrusted symlink"):
                state.copy_authority(root / "trusted-link" / "user.d", root / "copy")
            self.assertFalse((root / "copy").exists())

            os.chmod(writable, 0o755)
            (writable / "data").unlink()
            (writable / "data").mkdir()
            (writable / "data" / "user.d").mkdir()
            (writable / "data" / "user.d" / "x.conf").write_text("public\n", encoding="utf-8")
            state.copy_authority(root / "trusted-link" / "user.d", root / "copy")
            self.assertEqual((root / "copy" / "x.conf").read_text(encoding="utf-8"), "public\n")

    def test_copy_preserves_tree_content_and_modes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            authority, _ = self.make_authority(root)
            os.chmod(authority / "a.conf", 0o640)
            output = root / "out" / "copy"
            state.copy_authority(authority, output)
            self.assertEqual((output / "a.conf").read_text(encoding="utf-8"), "public\n")
            self.assertEqual((output / "nested" / "b.conf").read_text(encoding="utf-8"), "public\n")
            self.assertEqual(stat.S_IMODE((output / "a.conf").stat().st_mode), 0o640)
            state.copy_authority(authority / "a.conf", root / "single" / "a.conf")
            self.assertEqual((root / "single" / "a.conf").read_text(encoding="utf-8"), "public\n")


if __name__ == "__main__":
    unittest.main()
