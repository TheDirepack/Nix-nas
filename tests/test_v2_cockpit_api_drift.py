from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

import nas_cockpit_api as api  # noqa: E402
from nas_common import CommandResult  # noqa: E402
from nas_operation_lock import OperationBusyError  # noqa: E402


class CockpitApiDriftTests(unittest.TestCase):
    def active(self) -> types.SimpleNamespace:
        return types.SimpleNamespace(coordination_token="coord-token", token="reservation-token")

    def test_diagnostic_falls_back_to_stderr(self) -> None:
        with (
            mock.patch.object(api.syslog, "syslog", side_effect=OSError("syslog down")),
            mock.patch.dict(os.environ, {"NAS_DIAGNOSTICS_STDERR": "1"}),
            mock.patch("sys.stderr", new_callable=io.StringIO) as stderr,
        ):
            api.diagnostic("x" * 2100)
        self.assertEqual(len(stderr.getvalue().strip()), 2000)

    def test_operation_error_redacts_secret_command_output(self) -> None:
        with mock.patch.object(api, "diagnostic") as diagnostic:
            error = api.operation_error(
                ["/run/current-system/sw/bin/nas-secrets", "show"], CommandResult(1, "secret", "secret")
            )
        self.assertRegex(str(error), r"Operation failed \(reference [0-9a-f]{12}\)")
        rendered = diagnostic.call_args.args[0]
        self.assertIn("secret command output redacted", rendered)
        self.assertNotIn("'secret'", rendered)

    def test_run_raises_for_checked_failure_and_returns_unchecked_result(self) -> None:
        failure = CommandResult(3, "partial", "denied")
        with mock.patch.object(api, "run_command", return_value=failure):
            with self.assertRaises(api.ApiError):
                api.run(["tool"])
            self.assertEqual(api.run(["tool"], check=False), failure)

    def test_static_and_status_helpers_use_v2_commands(self) -> None:
        links = api.static_links()
        self.assertEqual(links["scheduler"], "/console/system/services#/timers")
        self.assertEqual(links["accountSettings"], "/settings/")
        self.assertEqual(links["docs"], "/console/cockpit/@localhost/nas/docs/index.html")
        self.assertNotIn("files", links)
        with mock.patch.object(api, "_json_command", return_value={"ok": True}) as command:
            self.assertEqual(api.update_status(), {"ok": True})
            self.assertEqual(api.first_start_status(), {"ok": True})
        calls = [call.args[0] for call in command.call_args_list]
        self.assertIn(["nas-update", "--status", "--json"], calls)
        self.assertTrue(any(call[:2] == ["nas-setup", "prepare-first-start"] for call in calls))

    def test_setup_status_is_read_only_and_preserves_first_start_state(self) -> None:
        status = {"status": "incomplete", "firstStart": {"status": "known"}}
        with mock.patch.object(api, "_json_command", return_value=status) as command:
            result = api.setup_status()
        self.assertEqual(result, status)
        command.assert_called_once_with([api._setup_entry(), "status"], optional=True)

    def test_operation_state_adds_action_conflicts_and_handles_io_error(self) -> None:
        with (
            mock.patch.object(api, "shared_operation_state", return_value={"busyClasses": ["runtime"], "active": []}),
            mock.patch.object(
                api,
                "managed_services_status",
                return_value={
                    "services": [
                        {
                            "id": "identity-sync",
                            "label": "Identity sync",
                            "managed": True,
                            "effective": True,
                            "available": True,
                            "runtimeAvailable": True,
                            "verified": True,
                            "workloadKind": "job",
                            "units": [{"unit": "nas-identity-sync.service", "role": "owner"}],
                        }
                    ]
                },
            ),
        ):
            result = api.operation_state()
        self.assertEqual(result["conflictsByAction"]["identity-sync"], ["runtime"])
        self.assertEqual(result["managedServicesConflicts"], ["runtime"])
        self.assertNotIn("workerOwnedActions", result)
        with mock.patch.object(api, "shared_operation_state", side_effect=OSError("denied")):
            result = api.operation_state()
        self.assertEqual(result["busyClasses"], [])
        self.assertIn("denied", result["error"])

    def test_first_start_job_status_validates_id_missing_and_payload(self) -> None:
        with self.assertRaisesRegex(api.ApiError, "Invalid first-start job identifier"):
            api.first_start_job_status("bad")
        job_id = "a" * 24
        with mock.patch.object(pathlib.Path, "read_text", side_effect=FileNotFoundError):
            self.assertEqual(api.first_start_job_status(job_id)["status"], "pending")
        with mock.patch.object(pathlib.Path, "read_text", return_value="{"):
            with self.assertRaisesRegex(api.ApiError, "Unable to read"):
                api.first_start_job_status(job_id)
        with mock.patch.object(pathlib.Path, "read_text", return_value=json.dumps({"jobId": "b" * 24})):
            with self.assertRaisesRegex(api.ApiError, "status is invalid"):
                api.first_start_job_status(job_id)
        payload = {"jobId": job_id, "status": "running"}
        with mock.patch.object(pathlib.Path, "read_text", return_value=json.dumps(payload)):
            self.assertEqual(api.first_start_job_status(job_id), payload)

    def test_write_private_new_is_exclusive_and_cleans_partial_write(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = pathlib.Path(raw) / "secret"
            api._write_private_new(path, "value")
            self.assertEqual(path.read_text(encoding="utf-8"), "value")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                api._write_private_new(path, "again")

    def test_start_first_start_unit_uses_hardened_transient_unit_and_reports_failure(self) -> None:
        with mock.patch.object(api, "run", return_value=CommandResult(0, "", "")) as run:
            api._start_first_start_unit(
                "a" * 24,
                pathlib.Path("/request"),
                pathlib.Path("/password"),
                ["/dev/disk/by-id/test-disk"],
            )
        command = run.call_args.args[0]
        self.assertEqual(command[:3], ["systemd-run", "--unit", f"nas-first-start-{'a' * 24}.service"])
        self.assertIn("--property=ProtectSystem=strict", command)
        self.assertIn("--property=ProtectHome=read-only", command)
        self.assertIn(
            "--property=RuntimeDirectory=nas-secret-runtime",
            command,
        )
        self.assertIn("--property=RuntimeDirectoryMode=0700", command)
        self.assertIn("--property=RuntimeDirectoryPreserve=yes", command)
        self.assertNotIn("--property=PrivateDevices=yes", command)
        self.assertIn("--property=DevicePolicy=closed", command)
        self.assertIn("--property=DeviceAllow=/dev/zfs rw", command)
        self.assertIn("--property=DeviceAllow=/dev/disk/by-id/test-disk rw", command)
        write_paths = next(value for value in command if value.startswith("--property=ReadWritePaths="))
        writable = write_paths.split("=")[-1].split()
        self.assertIn("/run/nas-secret-runtime", writable)
        self.assertNotIn("/run", writable)
        self.assertNotIn("/run/nas-secrets", writable)
        self.assertIn("/var/lib/nas-first-start", write_paths)
        self.assertIn("/var/lib/nas-control-plane", write_paths)
        self.assertIn("/etc", writable)
        self.assertNotIn("/home", writable)
        self.assertIn("--property=ReadWritePaths=-/tank", command)
        self.assertIn("--property=Environment=NAS_SETUP_ALLOW_ROOT=1", command)
        self.assertTrue(any(item.startswith("--property=Environment=NAS_PUBLIC_HOST=") for item in command))
        self.assertIn(
            "--property=Environment=NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE=/run/nas-secrets/authentik/bootstrap-token",
            command,
        )
        self.assertEqual(command[command.index("--") + 1], api._setup_entry())
        self.assertIn("--password-file", command)
        with mock.patch.object(api, "run", return_value=CommandResult(1, "", "failed")):
            with self.assertRaises(api.ApiError):
                api._start_first_start_unit("b" * 24, pathlib.Path("/r"), pathlib.Path("/p"), ["/dev/test"])

    def prepared_first_start(self) -> dict[str, object]:
        return {
            "status": "ready",
            "planDigest": "a" * 64,
            "requiresDestructiveConfirmation": True,
            "storage": {"devices": ["/dev/a", "/dev/b"]},
        }

    def administrator(self) -> dict[str, str]:
        return {
            "username": "nasadmin",
            "name": "NAS Administrator",
            "email": "admin@example.test",
            "password": "admin-password",
        }

    def test_start_first_start_rejects_bad_inputs_before_reservation(self) -> None:
        cases = [
            ({"password": "x\ny", "administrator": self.administrator(), "planDigest": "a" * 64}, "single line"),
            (
                {
                    "password": "keepass fixture passphrase",
                    "administrator": {**self.administrator(), "email": "not-an-email"},
                    "planDigest": "a" * 64,
                },
                "email is invalid",
            ),
            (
                {
                    "password": "keepass fixture passphrase",
                    "administrator": {**self.administrator(), "password": "too-short"},
                    "planDigest": "a" * 64,
                },
                "at least 12",
            ),
            (
                {
                    "password": "keepass fixture passphrase",
                    "administrator": {**self.administrator(), "username": "akadmin"},
                    "planDigest": "a" * 64,
                },
                "reserved bootstrap",
            ),
            (
                {"password": "keepass fixture passphrase", "administrator": self.administrator(), "planDigest": "bad"},
                "plan digest",
            ),
            (
                {
                    "password": "keepass fixture passphrase",
                    "administrator": self.administrator(),
                    "planDigest": "a" * 64,
                    "devices": ["/dev/a", "/dev/a"],
                },
                "duplicates",
            ),
            (
                {
                    "password": "keepass fixture passphrase",
                    "administrator": self.administrator(),
                    "planDigest": "a" * 64,
                    "allowDestructiveStorage": "yes",
                },
                "flags must be boolean",
            ),
        ]
        with mock.patch.object(api, "reserve_operation") as reserve:
            for request, message in cases:
                with self.subTest(request=request), self.assertRaisesRegex(api.ApiError, message):
                    api.start_first_start(request)
        reserve.assert_not_called()

    def test_start_first_start_rejects_status_digest_device_and_destructive_mismatches(self) -> None:
        request = {
            "password": "keepass fixture passphrase",
            "administrator": self.administrator(),
            "planDigest": "a" * 64,
            "devices": ["/dev/a", "/dev/b"],
        }
        with mock.patch.object(api, "first_start_status", return_value={"status": "complete"}):
            self.assertEqual(api.start_first_start(request)["status"], "complete")
        with mock.patch.object(api, "first_start_status", return_value={"status": "blocked", "message": "not ready"}):
            with self.assertRaisesRegex(api.ApiError, "not ready"):
                api.start_first_start(request)
        bad = self.prepared_first_start()
        bad["planDigest"] = "b" * 64
        with mock.patch.object(api, "first_start_status", return_value=bad):
            with self.assertRaisesRegex(api.ApiError, "stale"):
                api.start_first_start(request)
        bad = self.prepared_first_start()
        bad["storage"] = {"devices": [5]}
        with mock.patch.object(api, "first_start_status", return_value=bad):
            with self.assertRaisesRegex(api.ApiError, "device plan is invalid"):
                api.start_first_start(request)
        with mock.patch.object(api, "first_start_status", return_value=self.prepared_first_start()):
            with self.assertRaisesRegex(api.ApiError, "Confirm destructive"):
                api.start_first_start(request)

    def test_start_first_start_submits_private_job_and_cancels_on_failure(self) -> None:
        request = {
            "password": "db keepass passphrase",
            "administrator": self.administrator(),
            "planDigest": "a" * 64,
            "devices": ["/dev/a", "/dev/b"],
            "allowDestructiveStorage": True,
            "encryptStorage": False,
            "confirmPasswordReapply": True,
        }
        active = self.active()
        writes: list[tuple[pathlib.Path, str]] = []
        with (
            mock.patch.object(api, "first_start_status", return_value=self.prepared_first_start()),
            mock.patch.object(api, "reserve_operation", return_value=active),
            mock.patch.object(api.secrets, "token_hex", return_value="c" * 24),
            mock.patch.object(pathlib.Path, "mkdir"),
            mock.patch.object(api.os, "chmod"),
            mock.patch.object(api, "_write_private_new", side_effect=lambda path, text: writes.append((path, text))),
            mock.patch.object(api, "_start_first_start_unit"),
        ):
            result = api.start_first_start(request)
        self.assertEqual(result, {"schemaVersion": 1, "jobId": "c" * 24, "status": "submitted"})
        self.assertEqual(len(writes), 2)
        self.assertIn("reservation-token", writes[0][1])
        self.assertNotIn("db keepass passphrase", writes[0][1])
        self.assertFalse(json.loads(writes[0][1])["encryptStorage"])
        self.assertEqual(json.loads(writes[1][1])["keepass"], "db keepass passphrase")
        self.assertEqual(json.loads(writes[1][1])["administrator"]["password"], "admin-password")

        with (
            mock.patch.object(api, "first_start_status", return_value=self.prepared_first_start()),
            mock.patch.object(api, "reserve_operation", return_value=active),
            mock.patch.object(api.secrets, "token_hex", return_value="d" * 24),
            mock.patch.object(pathlib.Path, "mkdir"),
            mock.patch.object(pathlib.Path, "unlink"),
            mock.patch.object(api.os, "chmod"),
            mock.patch.object(api, "_write_private_new"),
            mock.patch.object(api, "_start_first_start_unit", side_effect=api.ApiError("launch failed")),
            mock.patch.object(api, "cancel_reservation") as cancel,
        ):
            with self.assertRaisesRegex(api.ApiError, "launch failed"):
                api.start_first_start(request)
        cancel.assert_called_once_with("reservation-token")

    def test_start_first_start_rechecks_recovery_after_reserving(self) -> None:
        request = {
            "password": "db keepass passphrase",
            "administrator": self.administrator(),
            "planDigest": "a" * 64,
            "devices": ["/dev/a", "/dev/b"],
            "allowDestructiveStorage": True,
        }
        blocked = {"status": "manual-recovery-required", "message": "Setup stopped at storage"}
        for second in (blocked, {**self.prepared_first_start(), "planDigest": "b" * 64}):
            with (
                self.subTest(second=second.get("status")),
                mock.patch.object(api, "first_start_status", side_effect=[self.prepared_first_start(), second]),
                mock.patch.object(api, "reserve_operation", return_value=self.active()),
                mock.patch.object(api, "cancel_reservation") as cancel,
                mock.patch.object(api, "_write_private_new") as write,
                mock.patch.object(api, "_start_first_start_unit") as start,
                self.assertRaises(api.ApiError),
            ):
                api.start_first_start(request)
            cancel.assert_called_once_with("reservation-token")
            write.assert_not_called()
            start.assert_not_called()

    def test_reconcile_first_start_parses_object_and_fallback_and_errors(self) -> None:
        with mock.patch.object(api, "run", return_value=CommandResult(0, '{"ok":true}', "")):
            self.assertTrue(api.reconcile_first_start({"note": "fixed"})["ok"])
        with mock.patch.object(api, "run", return_value=CommandResult(0, "[]", "")):
            self.assertEqual(api.reconcile_first_start({"note": "fixed"}), {"ok": True})
        with mock.patch.object(api, "run", return_value=CommandResult(0, "{", "")):
            with self.assertRaisesRegex(api.ApiError, "invalid recovery JSON"):
                api.reconcile_first_start({"note": "fixed"})
        with mock.patch.object(api, "run", return_value=CommandResult(2, "", "bad")):
            with self.assertRaises(api.ApiError):
                api.reconcile_first_start({"note": "fixed"})

    def test_run_action_discovers_v2_jobs_and_rejects_unknown_actions(self) -> None:
        with mock.patch.object(api, "managed_services_status", return_value={"services": []}):
            with self.assertRaisesRegex(api.ApiError, "Unknown action"):
                api.run_action("missing")
        with (
            mock.patch.object(
                api,
                "managed_services_status",
                return_value={
                    "services": [
                        {
                            "id": "identity-sync",
                            "label": "Identity sync",
                            "managed": True,
                            "effective": True,
                            "available": True,
                            "runtimeAvailable": True,
                            "verified": True,
                            "workloadKind": "job",
                            "units": [{"unit": "nas-identity-sync.service", "role": "owner"}],
                        }
                    ]
                },
            ),
            mock.patch.object(api, "run", return_value=CommandResult(0, "ok", "")) as run,
        ):
            result = api.run_action("identity-sync")
        self.assertTrue(result["ok"])
        self.assertEqual(result["commands"][0]["stdout"], "ok")
        run.assert_called_once_with(
            ("systemctl", "start", "nas-identity-sync.service"),
            check=False,
            timeout_seconds=21600,
        )

    def test_host_action_admits_without_holding_the_worker_lock_and_reports_failure(self) -> None:
        with (
            mock.patch.object(api, "reserve_operation", side_effect=OperationBusyError("busy")) as admission,
            mock.patch.object(api, "acquire_operation") as acquire,
            mock.patch.object(api, "run") as run,
        ):
            with self.assertRaisesRegex(api.ApiError, "busy"):
                api.run_action("protected-restart")
        admission.assert_called_once_with("protected-restart", ("identity", "runtime"))
        acquire.assert_not_called()
        run.assert_not_called()
        with (
            mock.patch.object(api, "reserve_operation") as admission,
            mock.patch.object(api, "acquire_operation") as acquire,
            mock.patch.object(api, "run", return_value=CommandResult(1, "", "failed")) as run,
            mock.patch.object(api, "diagnostic"),
        ):
            with self.assertRaisesRegex(api.ApiError, "Operation failed"):
                api.run_action("protected-restart")
        acquire.assert_not_called()
        run.assert_called_once_with(
            ("systemctl", "start", "nas-protected-restart.service"), check=False, timeout_seconds=300
        )

    def test_set_managed_service_validates_and_propagates_coordination(self) -> None:
        with self.assertRaisesRegex(api.ApiError, "service identifier"):
            api.set_managed_service("BAD", "always")
        with self.assertRaisesRegex(api.ApiError, "Invalid service mode"):
            api.set_managed_service("demo", "sometimes")
        active = self.active()
        with (
            mock.patch.object(api, "acquire_operation", return_value=contextlib.nullcontext(active)),
            mock.patch.object(api, "run", return_value=CommandResult(0, '{"ok":true}', "")) as run,
            mock.patch.object(api, "managed_apply_timeout", return_value=1234),
        ):
            self.assertTrue(api.set_managed_service("demo", "always")["ok"])
        self.assertEqual(run.call_args.kwargs["env"]["NAS_OPERATION_COORDINATION_TOKEN"], "coord-token")
        self.assertEqual(run.call_args.kwargs["timeout_seconds"], 1264)
        with (
            mock.patch.object(api, "acquire_operation", return_value=contextlib.nullcontext(active)),
            mock.patch.object(api, "run", return_value=CommandResult(0, "[]", "")),
        ):
            self.assertEqual(api.set_managed_service("demo", "off"), {"ok": True})
        with (
            mock.patch.object(api, "acquire_operation", return_value=contextlib.nullcontext(active)),
            mock.patch.object(api, "run", return_value=CommandResult(0, "{", "")),
        ):
            with self.assertRaisesRegex(api.ApiError, "invalid JSON"):
                api.set_managed_service("demo", "off")
        with mock.patch.object(api, "acquire_operation", side_effect=OperationBusyError("busy")):
            with self.assertRaisesRegex(api.ApiError, "busy"):
                api.set_managed_service("demo", "off")

    def test_overview_aggregates_v2_services_and_probe_failures(self) -> None:
        managed = {"services": [{"id": "demo", "units": [{"unit": "demo.service"}, {"bad": True}]}]}
        healthy = CommandResult(0, "all pools are healthy", "")
        with (
            mock.patch.object(api, "managed_services_status", return_value=managed),
            mock.patch.object(api, "setup_status", return_value={"status": "ready"}),
            mock.patch.object(api, "update_status", return_value={"ok": True}),
            mock.patch.object(
                api, "service_states", return_value={"demo.service": {"activeState": "active"}}
            ) as states,
            mock.patch.object(api, "run", return_value=healthy),
            mock.patch.object(api, "operation_state", return_value={"busyClasses": []}),
            mock.patch.object(api, "portal_entries", return_value=[{"url": "/demo"}]),
            mock.patch.object(api, "read_optional_text", return_value=None),
            mock.patch.object(api.socket, "gethostname", return_value="nas-host"),
            mock.patch.object(pathlib.Path, "exists", return_value=True),
        ):
            result = api.overview()
        self.assertEqual(result["host"], "nas-host")
        self.assertTrue(result["zfs"]["healthy"])
        self.assertEqual(result["managedServices"], managed)
        self.assertIn("demo.service", states.call_args.args[0])

        with (
            mock.patch.object(api, "managed_services_status", return_value={"services": []}),
            mock.patch.object(api, "setup_status", side_effect=RuntimeError("probe failed")),
            mock.patch.object(api, "update_status", return_value={}),
            mock.patch.object(api, "service_states", return_value={}),
            mock.patch.object(api, "run", return_value=CommandResult(1, "", "offline")),
            mock.patch.object(api, "operation_state", return_value={}),
            mock.patch.object(api, "portal_entries", return_value=[]),
            mock.patch.object(api, "read_optional_text", return_value=None),
            mock.patch.object(api.secrets, "token_hex", return_value="f" * 12),
        ):
            result = api.overview()
        self.assertFalse(result["setup"]["ok"])
        self.assertIn("reference", result["setup"]["error"])
        self.assertFalse(result["zfs"]["healthy"])

    def test_read_optional_text_missing_empty_and_value(self) -> None:
        path = mock.Mock()
        path.read_text.side_effect = OSError("gone")
        self.assertIsNone(api.read_optional_text(path))
        path.read_text.side_effect = None
        path.read_text.return_value = "  "
        self.assertIsNone(api.read_optional_text(path))
        path.read_text.return_value = " warning \n"
        self.assertEqual(api.read_optional_text(path), "warning")

    def test_source_control_read_operations_and_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            with (
                mock.patch.object(api, "CONFIG_DIR", root),
                mock.patch.object(api, "run", return_value=CommandResult(0, "ok", "")) as run,
            ):
                for operation in ("status", "diff", "log"):
                    result = api.source_control({"operation": operation})
                    self.assertTrue(result["ok"])
                self.assertEqual(run.call_count, 3)

            # Direct pull/rebuild mutations are no longer supported; every deployment activation reaches nas-update
            for operation in ("pull", "rebuild", "pull-rebuild"):
                with (
                    mock.patch.object(api, "CONFIG_DIR", root),
                    mock.patch.object(api, "run") as run,
                    mock.patch.object(api, "acquire_operation") as acquire,
                ):
                    with self.assertRaisesRegex(api.ApiError, "Unsupported"):
                        api.source_control({"operation": operation})
                    run.assert_not_called()
                    acquire.assert_not_called()

            # Guarded update activations reach nas-update via systemd units
            with (
                mock.patch.object(api, "CONFIG_DIR", root),
                mock.patch.object(api, "run", return_value=CommandResult(0, "ok", "")) as run,
            ):
                result = api.update_control({"operation": "preview"})
            self.assertTrue(result["ok"])
            self.assertEqual(result["unit"], "nas-update-preview.service")
            run.assert_called_once_with(
                ["systemctl", "start", "--no-block", "nas-update-preview.service"],
                check=False,
                timeout_seconds=60,
            )
            with (
                mock.patch.object(api, "CONFIG_DIR", root),
                mock.patch.object(api, "update_status", return_value={"applyBlockers": []}),
                mock.patch.object(api, "run", return_value=CommandResult(0, "ok", "")) as run,
            ):
                result = api.update_control({"operation": "apply"})
            self.assertEqual(result["unit"], "nas-update-apply.service")

    def test_update_apply_is_refused_when_nas_update_reports_a_blocker(self) -> None:
        unconfigured = {
            "code": "external-probe-unconfigured",
            "message": "Applying an update requires an independent management probe.",
        }
        cases = (
            ({"applyBlockers": [unconfigured]}, "requires an independent management probe"),
            ({"ok": False, "error": "nas-update failed"}, "status is unavailable"),
            ({"ok": True}, "status is unavailable"),
        )
        with tempfile.TemporaryDirectory() as raw:
            for status, expected in cases:
                with self.subTest(status=status):
                    with (
                        mock.patch.object(api, "CONFIG_DIR", pathlib.Path(raw)),
                        mock.patch.object(api, "update_status", return_value=status),
                        mock.patch.object(api, "run") as run,
                    ):
                        with self.assertRaisesRegex(api.ApiError, expected):
                            api.update_control({"operation": "apply"})
                        run.assert_not_called()
            # Validation and fetching never activate a generation, so they stay available.
            with (
                mock.patch.object(api, "CONFIG_DIR", pathlib.Path(raw)),
                mock.patch.object(api, "update_status", return_value={"applyBlockers": [unconfigured]}) as status,
                mock.patch.object(api, "run", return_value=CommandResult(0, "", "")),
            ):
                self.assertEqual(api.update_control({"operation": "sync"})["unit"], "nas-update-sync.service")
                status.assert_not_called()

    def test_source_control_rejects_unknown_missing_directory_busy_and_failed_mutation(self) -> None:
        with self.assertRaisesRegex(api.ApiError, "Unsupported source-control"):
            api.source_control({"operation": "reset"})
        with self.assertRaisesRegex(api.ApiError, "Unsupported"):
            api.source_control({"operation": "pull"})
        with mock.patch.object(api, "CONFIG_DIR", pathlib.Path("/definitely/missing")):
            with self.assertRaisesRegex(api.ApiError, "does not exist"):
                api.source_control({"operation": "status"})
        with self.assertRaisesRegex(api.ApiError, "Unsupported"):
            api.update_control({"operation": "reset"})
        with mock.patch.object(api, "CONFIG_DIR", pathlib.Path("/definitely/missing")):
            with self.assertRaisesRegex(api.ApiError, "does not exist"):
                api.update_control({"operation": "preview"})
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            with (
                mock.patch.object(api, "CONFIG_DIR", root),
                mock.patch.object(api, "run", return_value=CommandResult(1, "", "failed")),
            ):
                with self.assertRaises(api.ApiError):
                    api.update_control({"operation": "sync"})

    def test_worker_dispatches_json_and_socket_actions(self) -> None:
        for command, handler in (
            ("source-control", "source_control"),
            ("update-control", "update_control"),
            ("first-start", "start_first_start"),
            ("first-start-reconcile", "reconcile_first_start"),
        ):
            with (
                self.subTest(command=command),
                mock.patch.object(api.os, "geteuid", return_value=0),
                mock.patch.object(sys, "argv", ["nas-cockpit-api-worker", command]),
                mock.patch.object(sys, "stdin", mock.Mock(buffer=io.BytesIO(b'{"test":true}'))),
                mock.patch.object(api, handler, return_value={"ok": True}) as run,
                mock.patch("sys.stdout", new_callable=io.StringIO) as stdout,
            ):
                self.assertEqual(api.worker_main(), 0)
                run.assert_called_once_with({"test": True})
                self.assertEqual(json.loads(stdout.getvalue()), {"ok": True})

        with (
            mock.patch.object(api.os, "geteuid", return_value=0),
            mock.patch.object(sys, "argv", ["nas-cockpit-api-worker", "serve", "/run/custom.sock"]),
            mock.patch.object(api, "serve_setup_api", return_value=23) as serve,
        ):
            self.assertEqual(api.worker_main(), 23)
            serve.assert_called_once_with("/run/custom.sock")

    def test_worker_dispatches_read_commands_and_handles_errors(self) -> None:
        cases = [
            (["nas-cockpit-api", "overview"], "overview", {"ok": True}),
            (["nas-cockpit-api", "operations"], "operation_state", {"ok": True}),
            (["nas-cockpit-api", "first-start-status"], "first_start_status", {"ok": True}),
        ]
        for argv, function, value in cases:
            with (
                self.subTest(argv=argv),
                mock.patch.object(api.os, "geteuid", return_value=0),
                mock.patch.object(sys, "argv", argv),
                mock.patch.object(api, function, return_value=value),
                mock.patch("sys.stdout", new_callable=io.StringIO) as stdout,
            ):
                self.assertEqual(api.worker_main(), 0)
                self.assertEqual(json.loads(stdout.getvalue()), value)

        with (
            mock.patch.object(api.os, "geteuid", return_value=1000),
            mock.patch.object(sys, "argv", ["nas-cockpit-api", "overview"]),
        ):
            self.assertEqual(api.worker_main(), 1)
        with (
            mock.patch.object(api.os, "geteuid", return_value=0),
            mock.patch.object(sys, "argv", ["nas-cockpit-api", "overview"]),
            mock.patch.object(api, "overview", side_effect=api.ApiError("bad")),
        ):
            self.assertEqual(api.worker_main(), 1)


if __name__ == "__main__":
    unittest.main()
