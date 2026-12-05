from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
for directory in (SERVICES, ROOT):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from tests.go_binaries import binary  # noqa: E402

MOUNTINFO = "\n".join(
    [
        "22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda2 rw",
        "40 22 0:40 / /tank rw shared:20 - zfs tank/nas rw,xattr",
        "41 22 0:41 / /srv/apps rw shared:21 - zfs tank/apps rw,xattr",
        "42 22 0:42 / /mnt/usb\\040disk rw shared:22 - ext4 /dev/sdb1 rw",
        "43 22 0:43 / /backup rw shared:23 - zfs vault/restic rw,xattr",
        "44 22 0:44 / /tankfoo rw shared:24 - xfs /dev/sdc1 rw",
        "45 22 0:45 / /run rw shared:25 - tmpfs tmpfs rw",
        "46 22 0:46 / /dev/shm rw shared:26 - tmpfs tmpfs rw",
        "47 22 0:47 / /proc rw shared:27 - proc proc rw",
        "malformed row without separator",
    ]
)
SECRET_REPOSITORY = "rest:https://backup-user:hunter2-secret@backup.example.test/nas"


class PolicyFixture:
    def __init__(self, root: pathlib.Path, **overrides) -> None:
        self.root = root
        self.repository_file = root / "restic-repository"
        self.mountinfo = root / "mountinfo"
        self.mountinfo.write_text(MOUNTINFO, encoding="utf-8")
        self.policy = {
            "schemaVersion": 1,
            "enabled": True,
            "repositorySource": "repository-file",
            "localRepository": "/tank/backups/restic-system",
            "repositoryFile": str(self.repository_file),
            "allowSamePoolRepository": False,
            "replication": False,
            "restoreVerification": True,
            "zfsPool": "tank",
            "zfsRoot": "/tank",
            "recordDirectory": str(root / "records"),
        }
        self.policy.update(overrides)
        self.path = root / "backup-policy.json"
        self.path.write_text(json.dumps(self.policy), encoding="utf-8")

    def repository(self, value: str) -> None:
        self.repository_file.write_text(value, encoding="utf-8")
        self.repository_file.chmod(0o600)

    def main(self, *argv: str, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        environment = {key: value for key, value in os.environ.items() if key != "SERVICE_RESULT"}
        environment.update(env or {})
        result = subprocess.run(
            [binary("nas-backup-status"), "--policy", str(self.path), "--mountinfo", str(self.mountinfo), *argv],
            capture_output=True,
            text=True,
            env=environment,
            check=False,
            timeout=30,
        )
        return result.returncode, result.stdout, result.stderr


class BackupStatusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)

    def rows(self, value: dict) -> dict[str, dict[str, str]]:
        return {row["id"]: row for row in value["rows"]}

    def test_configured_completed_and_restore_verified_are_distinct_observations(self) -> None:
        fixture = PolicyFixture(self.root)
        fixture.repository("rclone:gdrive:nas-backup\n")

        code, out, _ = fixture.main("status")
        self.assertEqual(code, 0)
        value = json.loads(out)
        rows = self.rows(value)
        self.assertEqual(rows["repository"]["state"], "ok")
        self.assertTrue(value["independentCopyConfigured"])
        self.assertFalse(value["ok"], "a configured repository is not a completed backup")
        self.assertEqual(rows["last-backup"]["state"], "unavailable")
        self.assertEqual(rows["restore-verification"]["state"], "unavailable")
        self.assertEqual(rows["independent-restore"]["summary"], "Not proven")
        self.assertFalse(value["independentRestoreProven"])

        finished = {"SERVICE_RESULT": "success", "EXIT_CODE": "exited", "EXIT_STATUS": "0"}
        self.assertEqual(fixture.main("record", "backup", env=finished)[0], 0)
        value = json.loads(fixture.main("status")[1])
        rows = self.rows(value)
        self.assertTrue(value["ok"])
        self.assertEqual(rows["last-backup"]["state"], "ok")
        self.assertEqual(rows["restore-verification"]["state"], "unavailable")
        self.assertFalse(value["independentRestoreProven"])

        self.assertEqual(fixture.main("record", "restore-verify", env=finished)[0], 0)
        value = json.loads(fixture.main("status")[1])
        rows = self.rows(value)
        self.assertEqual(rows["restore-verification"]["state"], "ok")
        self.assertIn("on this host", rows["restore-verification"]["detail"])
        # Restoring on the same host never proves disaster recovery.
        self.assertFalse(value["independentRestoreProven"])
        self.assertNotEqual(rows["independent-restore"]["state"], "ok")

    def test_success_for_a_previous_repository_is_not_reported_for_the_current_one(self) -> None:
        fixture = PolicyFixture(self.root)
        fixture.repository("rclone:old:nas-backup")
        finished = {"SERVICE_RESULT": "success"}
        self.assertEqual(fixture.main("record", "backup", env=finished)[0], 0)
        self.assertEqual(fixture.main("record", "restore-verify", env=finished)[0], 0)
        self.assertTrue(json.loads(fixture.main("status")[1])["ok"])
        record = json.loads((self.root / "records" / "backup.json").read_text(encoding="utf-8"))
        self.assertNotIn("old:nas-backup", json.dumps(record))

        fixture.repository("rclone:new:nas-backup")
        value = json.loads(fixture.main("status")[1])
        rows = self.rows(value)
        self.assertFalse(value["ok"])
        self.assertIsNone(value["lastBackup"])
        self.assertEqual(rows["last-backup"]["summary"], "No run recorded")
        self.assertIn("current repository", rows["last-backup"]["detail"])
        self.assertEqual(rows["restore-verification"]["summary"], "No run recorded")

        # A record without a fingerprint (older format or unreadable file) never counts.
        (self.root / "records" / "backup.json").write_text(
            json.dumps({"result": "success", "finishedAt": "2026-11-09T03:00:00+00:00"}), encoding="utf-8"
        )
        self.assertIsNone(json.loads(fixture.main("status")[1])["lastBackup"])

    def test_result_is_bound_to_the_repository_captured_when_the_run_started(self) -> None:
        fixture = PolicyFixture(self.root)
        fixture.repository("rclone:old:nas-backup")
        self.assertEqual(fixture.main("start", "backup")[0], 0)
        attempt = self.root / "records" / "backup.attempt.json"
        self.assertEqual(stat.S_IMODE(attempt.stat().st_mode), 0o600)
        # The operator replaces the repository while the old run is still going.
        fixture.repository("rclone:new:nas-backup")
        self.assertEqual(fixture.main("record", "backup", env={"SERVICE_RESULT": "success"})[0], 0)
        self.assertFalse(attempt.exists())
        value = json.loads(fixture.main("status")[1])
        self.assertIsNone(value["lastBackup"], "the old repository's success must not label the new one")
        self.assertEqual(self.rows(value)["last-backup"]["summary"], "No run recorded")

    def test_failed_backup_run_is_reported_as_failed(self) -> None:
        fixture = PolicyFixture(self.root)
        fixture.repository("s3:host/bucket")
        env = {"SERVICE_RESULT": "exit-code", "EXIT_CODE": "exited", "EXIT_STATUS": "1"}
        self.assertEqual(fixture.main("record", "backup", env=env)[0], 0)
        value = json.loads(fixture.main("status")[1])
        self.assertFalse(value["ok"])
        self.assertEqual(self.rows(value)["last-backup"]["summary"], "Failed")
        self.assertIn("exit-code", self.rows(value)["last-backup"]["detail"])

    def test_same_pool_repository_is_never_reported_as_independent(self) -> None:
        for overrides, repository in (
            ({}, "/tank/backups/restic"),
            ({"repositorySource": "local", "repositoryFile": None, "allowSamePoolRepository": True}, None),
        ):
            with self.subTest(overrides=overrides):
                fixture = PolicyFixture(self.root, **overrides)
                if repository is not None:
                    fixture.repository(repository)
                env = {"SERVICE_RESULT": "success"}
                self.assertEqual(fixture.main("record", "backup", env=env)[0], 0)
                value = json.loads(fixture.main("status")[1])
                self.assertFalse(value["independentCopyConfigured"])
                self.assertFalse(value["ok"], "a successful same-pool backup is not independent")
                self.assertEqual(self.rows(value)["repository"]["summary"], "Same pool")
                self.assertEqual(self.rows(value)["repository"]["state"], "attention")

    def test_replication_supplies_the_independent_copy_for_a_same_pool_repository(self) -> None:
        fixture = PolicyFixture(
            self.root, repositorySource="local", repositoryFile=None, allowSamePoolRepository=True, replication=True
        )
        self.assertEqual(fixture.main("record", "backup", env={"SERVICE_RESULT": "success"})[0], 0)
        value = json.loads(fixture.main("status")[1])
        self.assertTrue(value["independentCopyConfigured"])
        self.assertTrue(value["ok"])
        self.assertEqual(self.rows(value)["replication"]["state"], "ok")
        self.assertEqual(self.rows(value)["repository"]["summary"], "Same pool")

    def test_disabled_backup_reports_not_configured(self) -> None:
        fixture = PolicyFixture(
            self.root, enabled=False, repositorySource="local", repositoryFile=None, restoreVerification=False
        )
        value = json.loads(fixture.main("status")[1])
        rows = self.rows(value)
        self.assertEqual(rows["repository"]["summary"], "Not configured")
        self.assertNotIn("last-backup", rows)
        self.assertNotIn("restore-verification", rows)
        self.assertFalse(value["ok"])

    def test_system_disk_repository_is_not_independent(self) -> None:
        fixture = PolicyFixture(self.root)
        fixture.repository("/var/lib/restic")
        self.assertEqual(fixture.main("record", "backup", env={"SERVICE_RESULT": "success"})[0], 0)
        value = json.loads(fixture.main("status")[1])
        self.assertFalse(value["independentCopyConfigured"])
        self.assertFalse(value["ok"])
        self.assertEqual(self.rows(value)["repository"]["summary"], "System disk")

    def test_disabled_restore_verification_is_visible(self) -> None:
        fixture = PolicyFixture(self.root, restoreVerification=False)
        fixture.repository("b2:bucket:nas")
        rows = self.rows(json.loads(fixture.main("status")[1]))
        self.assertEqual(rows["restore-verification"]["summary"], "Disabled")

    def test_status_never_prints_the_repository_string(self) -> None:
        fixture = PolicyFixture(self.root)
        fixture.repository(SECRET_REPOSITORY)
        code, out, err = fixture.main("status")
        self.assertEqual(code, 0)
        self.assertNotIn("hunter2", out + err)
        self.assertNotIn("backup.example.test", out + err)
        self.assertEqual(json.loads(out)["repository"]["backend"], "rest")

    def test_unreadable_or_malformed_repository_file_is_unavailable(self) -> None:
        fixture = PolicyFixture(self.root)
        value = json.loads(fixture.main("status")[1])
        self.assertEqual(self.rows(value)["repository"]["state"], "unavailable")
        for content in ("", "\n", "rclone:a\nrclone:b\n", "x" * 5000):
            with self.subTest(content=content[:20]):
                fixture.repository(content)
                value = json.loads(fixture.main("status")[1])
                self.assertEqual(value["repository"]["location"], "unavailable")
                self.assertFalse(value["independentCopyConfigured"])

    def test_policy_errors_fail_closed(self) -> None:
        fixture = PolicyFixture(self.root)
        for policy in ("{broken", json.dumps({"schemaVersion": 2}), json.dumps({**fixture.policy, "enabled": "yes"})):
            with self.subTest(policy=policy[:30]):
                fixture.path.write_text(policy, encoding="utf-8")
                code, out, err = fixture.main("status")
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("nas-backup-status:", err)
        relative = {**fixture.policy, "repositoryFile": "relative/file"}
        fixture.path.write_text(json.dumps(relative), encoding="utf-8")
        self.assertEqual(fixture.main("check-readiness")[0], 2)


class ReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)

    def test_readiness_matrix(self) -> None:
        cases = (
            ("network repository", {}, "rclone:gdrive:nas-backup", 0, ""),
            ("off-pool local disk", {}, "/mnt/usb disk/restic", 0, ""),
            ("backup disk not yet mounted", {}, "/mnt/usb/restic", 0, ""),
            ("same-pool repository file", {}, "/tank/backups/restic", 1, "managed ZFS pool"),
            ("same-pool local: prefix", {}, "local:/srv/apps/restic", 1, "managed ZFS pool"),
            ("relative repository", {}, "restic", 1, "absolute local path"),
            ("backend without destination", {}, "rclone:", 1, "with a destination"),
            ("tmpfs repository", {}, "/run/restic", 1, "lost at reboot"),
            ("unverifiable mount", {"mountinfo": ""}, "/mnt/usb/restic", 1, "could not be determined"),
            ("missing repository file", {}, None, 1, "unreadable"),
            ("replication covers same-pool", {"replication": True}, "/tank/backups/restic", 0, ""),
            (
                "local repository without replication",
                {"repositorySource": "local", "repositoryFile": None, "allowSamePoolRepository": True},
                None,
                1,
                "off-pool Restic repository",
            ),
            (
                "backup disabled without replication",
                {"enabled": False, "repositorySource": "local", "repositoryFile": None},
                None,
                1,
                "off-pool Restic repository",
            ),
        )
        for name, overrides, repository, expected, message in cases:
            with self.subTest(name):
                case_root = self.root / name.replace(" ", "-")
                case_root.mkdir()
                overrides = dict(overrides)
                mountinfo = overrides.pop("mountinfo", None)
                fixture = PolicyFixture(case_root, **overrides)
                if mountinfo is not None:
                    fixture.mountinfo.write_text(str(mountinfo), encoding="utf-8")
                if repository is not None:
                    fixture.repository(repository)
                code, out, err = fixture.main("check-readiness")
                self.assertEqual(code, expected, err)
                self.assertEqual(out, "")
                self.assertIn(message, err)
                if repository:
                    self.assertNotIn(repository, err)


class NixWiringTests(unittest.TestCase):
    """Keep the Nix-written policy and unit hooks aligned with this CLI."""

    def runtime_keys(self) -> set[str]:
        policy = (ROOT / "modules/nas/internal/backup-policy.nix").read_text(encoding="utf-8")
        block = policy.split("  runtime = {", 1)[1].split("\n  };", 1)[0]
        keys: set[str] = set()
        for line in block.splitlines():
            line = line.strip()
            if line.startswith("inherit "):
                keys.update(line.removeprefix("inherit ").rstrip(";").split())
            elif "=" in line:
                keys.add(line.split("=", 1)[0].strip())
        return keys

    def test_nix_runtime_policy_has_exactly_the_fields_the_cli_loads(self) -> None:
        keys = self.runtime_keys()
        self.assertEqual(
            keys,
            {
                "schemaVersion",
                "enabled",
                "repositorySource",
                "localRepository",
                "repositoryFile",
                "allowSamePoolRepository",
                "replication",
                "restoreVerification",
                "zfsPool",
                "zfsRoot",
                "recordDirectory",
            },
        )
        with tempfile.TemporaryDirectory() as raw:
            fixture = PolicyFixture(pathlib.Path(raw))
            self.assertEqual(set(fixture.policy), keys)
            for key in sorted(keys - {"repositoryFile"}):
                with self.subTest(missing=key):
                    reduced = {name: value for name, value in fixture.policy.items() if name != key}
                    fixture.path.write_text(json.dumps(reduced), encoding="utf-8")
                    code, _stdout, _stderr = fixture.main("status")
                    self.assertNotEqual(code, 0)

    def test_units_record_results_and_readiness_checks_location(self) -> None:
        storage = (ROOT / "modules/nas/config/storage-monitoring.nix").read_text(encoding="utf-8")
        readiness = (ROOT / "modules/nas/config/install-readiness.nix").read_text(encoding="utf-8")
        self.assertIn(
            'environment.etc."nas-control/backup-policy.json".text = builtins.toJSON backupPolicy.runtime;', storage
        )
        backup_unit = storage.split("systemd.services.restic-backups-nas-boot-system =", 1)[1].split(
            "systemd.services.", 1
        )[0]
        verify_unit = storage.split("systemd.services.nas-backup-restore-verify =", 1)[1].split("script = ''", 1)[0]
        # The leading dash keeps a recording failure from changing the run result.
        for name, unit in (("backup", backup_unit), ("restore-verify", verify_unit)):
            for hook, command in (("ExecStartPre", "start"), ("ExecStopPost", "record")):
                with self.subTest(unit=name, hook=hook):
                    self.assertRegex(
                        unit, rf'{hook} = \[ "-\$\{{nasBackupStatus\}}/bin/nas-backup-status {command} {name}" \];'
                    )
        self.assertIn("${nasInternal.nasBackupStatus}/bin/nas-backup-status check-readiness", readiness)
        self.assertNotIn("backup.remote", storage + readiness)


if __name__ == "__main__":
    unittest.main()
