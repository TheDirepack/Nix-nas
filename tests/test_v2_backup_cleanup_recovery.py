from __future__ import annotations

import json
import pathlib
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests.go_binaries import binary  # noqa: E402


def _native_inventory(artifact: pathlib.Path) -> dict:
    return {
        "schemaVersion": 1,
        "resources": [
            {
                "id": "database",
                "path": "/var/lib/example-db",
                "consistency": "native-dump",
                "nativeDump": {
                    "preparationService": "database-dump",
                    "preparationUnit": "nas-v2-database-dump.service",
                    "artifactResource": "database-artifact",
                    "artifactPath": str(artifact),
                },
            }
        ],
    }


class Ws03CleanupRecoveryTests(unittest.TestCase):
    def run_backup(
        self,
        command: str,
        inventory: pathlib.Path,
        paths: pathlib.Path,
        state: pathlib.Path,
        staging: pathlib.Path,
        zfs: pathlib.Path,
        systemctl: pathlib.Path,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                binary("nas-v2"),
                command,
                "--inventory",
                str(inventory),
                "--paths",
                str(paths),
                "--state",
                str(state),
                "--staging-root",
                str(staging),
                "--zfs",
                str(zfs),
                "--systemctl",
                str(systemctl),
            ],
            capture_output=True,
            check=False,
            text=True,
            timeout=10,
        )

    def test_restic_cleanup_unit_preserves_inherited_stop_deadline(self):
        source = (ROOT / "modules/nas/config/storage-monitoring.nix").read_text(encoding="utf-8")
        unit = source.split("systemd.services.restic-backups-nas-boot-system = ", 1)[1]
        unit = unit.split("systemd.services.nas-backup-authentik-dump", 1)[0]
        self.assertNotIn("TimeoutStopSec", unit)

    def test_native_subprocess_fixture_partial_dump_is_cleaned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            staging = root / "backup-staging"
            artifact = staging / "database-artifact"
            bin_dir = root / "bin"
            bin_dir.mkdir()
            zfs_fake = bin_dir / "zfs"
            zfs_fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            zfs_fake.chmod(0o755)
            inventory_path = root / "inventory.json"
            paths_path = root / "paths.txt"
            state_path = root / "state.json"
            log = root / "systemctl.jsonl"
            ctl_fake = bin_dir / "systemctl"
            ctl_fake.write_text(
                f"#!{sys.executable}\n"
                "import json, pathlib, sys\n"
                f"artifact = pathlib.Path({str(artifact)!r})\n"
                f"state = pathlib.Path({str(state_path)!r})\n"
                f"log = pathlib.Path({str(log)!r})\n"
                "args = sys.argv[1:]\n"
                "if args == ['restart', 'nas-v2-database-dump.service']:\n"
                "    (artifact / 'partial.dump').write_bytes(b'partial-sensitive-bytes')\n"
                "elif args != ['stop', 'nas-v2-database-dump.service']:\n"
                "    raise SystemExit('unexpected command')\n"
                "with log.open('a') as handle:\n"
                "    handle.write(json.dumps({'argv': args, 'state': json.loads(state.read_text()),\n"
                "                             'partial': (artifact / 'partial.dump').read_text()}) + '\\n')\n"
                "if args[0] == 'restart':\n"
                "    raise SystemExit('simulated preparation failure')\n",
                encoding="utf-8",
            )
            ctl_fake.chmod(0o755)
            inventory_path.write_text(json.dumps(_native_inventory(artifact)), encoding="utf-8")
            result = self.run_backup(
                "backup-prepare", inventory_path, paths_path, state_path, staging, zfs_fake, ctl_fake
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("simulated preparation failure", json.dumps(json.loads(result.stdout)["failures"]))
            cleaned = self.run_backup(
                "backup-cleanup", inventory_path, paths_path, state_path, staging, zfs_fake, ctl_fake
            )
            self.assertEqual(cleaned.returncode, 0, cleaned.stderr)
            entry = {"source": "database", **_native_inventory(artifact)["resources"][0]["nativeDump"]}
            self.assertEqual(
                [json.loads(line) for line in log.read_text().splitlines()],
                [
                    {
                        "argv": [operation, "nas-v2-database-dump.service"],
                        "state": {"schemaVersion": 1, "snapshots": [], "nativeDumps": [entry]},
                        "partial": "partial-sensitive-bytes",
                    }
                    for operation in ("restart", "stop")
                ],
            )
            self.assertFalse(paths_path.exists())
            self.assertFalse(state_path.exists())
            self.assertFalse(artifact.exists())
            self.assertFalse(artifact.is_symlink())
            self.assertEqual(list(staging.rglob("*")), [])

    def test_native_sqlite_dump_roundtrip_through_staging(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            staging = root / "backup-staging"
            artifact = staging / "database-artifact"
            bin_dir = root / "bin"
            bin_dir.mkdir()
            source_db = root / "source.db"
            with closing(sqlite3.connect(source_db)) as handle, handle:
                handle.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, value TEXT)")
                handle.execute("INSERT INTO t (value) VALUES ('hello')")
            zfs_fake = bin_dir / "zfs"
            zfs_fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            zfs_fake.chmod(0o755)
            ctl_fake = bin_dir / "systemctl"
            log = root / "systemctl.log"
            ctl_fake.write_text(
                "#!/bin/sh\n"
                "set -eu\n"
                f'printf \'%s %s\\n\' "$1" "$2" >> {shlex.quote(str(log))}\n'
                'case "$1:$2" in\n'
                "  stop:nas-v2-database-dump.service) exit 0 ;;\n"
                "  restart:nas-v2-database-dump.service) ;;\n"
                "  *) exit 93 ;;\n"
                "esac\n"
                f"mkdir -p {shlex.quote(str(artifact))}\n"
                f"{shlex.quote(sys.executable)} - {shlex.quote(str(source_db))} "
                f"{shlex.quote(str(artifact / 'backup.db'))} <<'PY'\n"
                "import pathlib, sqlite3, sys\n"
                "from contextlib import closing\n"
                "source = pathlib.Path(sys.argv[1])\n"
                "destination = pathlib.Path(sys.argv[2])\n"
                "with closing(sqlite3.connect(f'file:{source}?mode=ro', uri=True)) as src:\n"
                "    with closing(sqlite3.connect(destination)) as dst:\n"
                "        src.backup(dst)\n"
                "PY\n",
                encoding="utf-8",
            )
            ctl_fake.chmod(0o755)
            inventory_path = root / "inventory.json"
            paths_path = root / "paths.txt"
            state_path = root / "state.json"
            inventory_path.write_text(json.dumps(_native_inventory(artifact)), encoding="utf-8")
            result = self.run_backup(
                "backup-prepare", inventory_path, paths_path, state_path, staging, zfs_fake, ctl_fake
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["paths"], [str(artifact)])
            dumped = artifact / "backup.db"
            self.assertTrue(dumped.is_file())
            with closing(sqlite3.connect(f"file:{dumped}?mode=ro", uri=True)) as handle:
                rows = handle.execute("SELECT value FROM t").fetchall()
            self.assertEqual(rows, [("hello",)])
            cleanup = self.run_backup(
                "backup-cleanup", inventory_path, paths_path, state_path, staging, zfs_fake, ctl_fake
            )
            self.assertEqual(cleanup.returncode, 0, cleanup.stderr)
            self.assertEqual(json.loads(cleanup.stdout)["destroyed"], [])
            self.assertEqual(
                log.read_text().splitlines(),
                ["restart nas-v2-database-dump.service", "stop nas-v2-database-dump.service"],
            )
            self.assertFalse(state_path.exists())
            self.assertFalse((artifact / "backup.db").exists())


if __name__ == "__main__":
    unittest.main()
