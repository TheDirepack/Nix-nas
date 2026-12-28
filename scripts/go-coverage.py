#!/usr/bin/env python3
"""Enforce statement coverage of the packages of go/ that Gobra does not prove in full.

Go unit tests and the Python black-box suites (which exercise the real
binaries built with -cover) both write counters; the floors apply to the
merged profile.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = "github.com/TheDirepack/Nix-nas/go"
BLACKBOX_SUITES = (
    "tests.test_backup_status",
    "tests.test_cli_surfaces",
    "tests.test_go_tooling",
    "tests.test_guarded_apply",
    "tests.test_nas_secrets_blackbox",
    "tests.test_unlock_api",
    "tests.test_storage_key_staging",
    "tests.test_v2_accelerator",
    "tests.test_v2_apply_budget",
    "tests.test_v2_authentik_blueprint",
    "tests.test_v2_backup",
    "tests.test_v2_backup_verify",
    "tests.test_v2_bootstrap",
    "tests.test_v2_control",
    "tests.test_v2_editor",
    "tests.test_v2_systemd_reconcile",
    "tests.test_v2_systemd_disable_reconcile",
    "tests.test_v2_firewalld_stateless",
    "tests.test_v2_generation",
    "tests.test_v2_history",
    "tests.test_v2_libvirt",
    "tests.test_v2_native_apply",
    "tests.test_v2_nmstate",
    "tests.test_v2_readiness",
    "tests.test_v2_session",
    "tests.test_state",
    "tests.test_doctor",
    "tests.test_setup_application_retirement",
)
FLOORS = {
    "cmd/nas-alertmanager-ntfy-config": 70.0,
    "cmd/nas-backup-secrets": 40.0,
    "cmd/nas-cockpit-api": 75.0,
    "cmd/nas-cockpit-gate": 60.0,
    "cmd/nas-doctor": 60.0,
    "cmd/nas-identity-sync": 50.0,
    "cmd/nas-mcp": 60.0,
    "cmd/nas-operation-run": 85.0,
    "cmd/nas-power": 35.0,
    "cmd/nas-preset": 60.0,
    "cmd/nas-secrets": 60.0,
    "cmd/nas-setup": 50.0,
    "cmd/nas-setup-storage": 60.0,
    "cmd/nas-state": 60.0,
    "cmd/nas-storage": 65.0,
    "cmd/nas-unlock-api": 55.0,
    "cmd/nas-update": 60.0,
    "cmd/nas-v2": 79.0,
    "internal/appbackup": 79.0,
    "internal/agentrule": 85.0,
    "internal/agents": 85.0,
    "internal/apply": 73.0,
    "internal/appmodel": 92.0,
    "internal/appsource": 88.0,
    "internal/appspec": 75.0,
    "internal/audit": 85.0,
    "internal/authentik": 86.0,
    "internal/backupstatus": 92.0,
    "internal/caddy": 84.0,
    "internal/cloudsync": 85.0,
    "internal/cmdexec": 85.0,
    "internal/cockpitapi": 80.0,
    "internal/cockpitgate": 90.0,
    "internal/compiler": 80.0,
    "internal/config": 67.0,
    "internal/control": 85.0,
    "internal/desiredstate": 77.0,
    "internal/diskcheck": 60.0,
    "internal/disks": 78.0,
    "internal/editor": 80.0,
    "internal/firewalld": 88.0,
    "internal/generation": 74.0,
    "internal/grantrule": 85.0,
    "internal/guard": 74.0,
    "internal/hardening": 90.0,
    "internal/healthrule": 100.0,
    "internal/history": 70.0,
    "internal/hostfs": 60.0,
    "internal/identity": 80.0,
    "internal/identityplan": 100.0,
    "internal/installer": 60.0,
    "internal/keepass": 83.0,
    "internal/lanmanagement": 75.0,
    "internal/libvirt": 86.0,
    "internal/lineio": 80.0,
    "internal/mcp": 88.0,
    "internal/nascommon": 80.0,
    "internal/nasdoctor": 80.0,
    "internal/naslog": 85.0,
    "internal/nassecrets": 75.0,
    "internal/nassetup": 80.0,
    "internal/nasstate": 70.0,
    "internal/nativetool": 93.0,
    "internal/nmstate": 83.0,
    "internal/oldversions": 80.0,
    "internal/opjournal": 85.0,
    "internal/oplock": 78.0,
    "internal/osupdate": 88.0,
    "internal/outcome": 100.0,
    "internal/platform": 86.0,
    "internal/podman": 86.0,
    "internal/preset": 80.0,
    "internal/privfile": 80.0,
    "internal/power": 85.0,
    "internal/projection": 80.0,
    "internal/readiness": 78.0,
    "internal/reconcile": 83.0,
    "internal/rootedfs": 73.0,
    "internal/secret": 81.0,
    "internal/setupconfig": 90.0,
    "internal/setupkp": 68.0,
    "internal/statefile": 76.0,
    "internal/stateio": 73.0,
    "internal/storage": 84.0,
    "internal/storagelife": 65.0,
    "internal/syncthing": 85.0,
    "internal/syspath": 80.0,
    "internal/systemd": 82.0,
    "internal/txn": 80.0,
    "internal/unitplan": 89.0,
    "internal/unittext": 94.0,
    "internal/unlockapi": 88.0,
}


def proved_packages() -> set[str]:
    """The rule packages that Gobra verifies in full. A floor would only ask for tests that repeat a proof."""
    return {
        job.parent.relative_to(ROOT / "go").as_posix()
        for job in (ROOT / "go/internal").glob("*rule/gobra.json")
        if not json.loads(job.read_text(encoding="utf-8")).get("only_files_with_header")
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default=os.environ.get("GO", "go"))
    parser.add_argument(
        "--blackbox", type=pathlib.Path, help="counters of a finished suite run instead of running the suites here"
    )
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory() as raw:
        unit = pathlib.Path(raw) / "unit"
        blackbox = args.blackbox or pathlib.Path(raw) / "blackbox"
        unit.mkdir()
        env = {**os.environ, "GOTOOLCHAIN": "local", "GOFLAGS": os.environ.get("GOFLAGS", "-mod=mod")}
        subprocess.run(
            [args.go, "test", "-count=1", "-cover", "-coverpkg=./...", "./...", "-args", f"-test.gocoverdir={unit}"],
            cwd=ROOT / "go",
            env=env,
            check=True,
        )
        if args.blackbox is None:
            blackbox.mkdir()
            subprocess.run(
                [sys.executable, "-m", "unittest", *BLACKBOX_SUITES],
                cwd=ROOT,
                env={
                    **{key: value for key, value in env.items() if key != "NAS_GO_BIN_DIR"},
                    "GOCOVERDIR": str(blackbox),
                    "NAS_REQUIRE_GO_BINARIES": "1",
                },
                check=True,
            )
        report = subprocess.run(
            [args.go, "tool", "covdata", "percent", f"-i={unit},{blackbox}"],
            cwd=ROOT / "go",
            env=env,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    measured: dict[str, float] = {}
    for line in report.splitlines():
        match = re.match(rf"\s*{re.escape(MODULE)}/(\S+)\s+coverage:\s+([0-9.]+)%", line)
        if match:
            measured[match.group(1)] = float(match.group(2))
    failed = False
    for package, floor in sorted(FLOORS.items()):
        value = measured.get(package)
        status = "ok" if value is not None and value >= floor else "FAIL"
        failed |= status == "FAIL"
        print(f"{status:4} {package:28} {value if value is not None else 0:5.1f}% (floor {floor:.0f}%)")
    proved = proved_packages()
    for package in sorted(proved & set(measured)):
        print(f"info {package:28} {measured[package]:5.1f}% (proved by Gobra)")
    unknown = sorted(set(measured) - set(FLOORS) - proved)
    if unknown:
        names = ", ".join(f"{package} ({measured[package]:.1f}%)" for package in unknown)
        print(f"FAIL packages without a coverage floor: {names}")
        failed = True
    # A command that no test runs leaves no counters. It may only hand over to
    # a package.
    for command in sorted((ROOT / "go/cmd").iterdir()):
        package = f"cmd/{command.name}"
        length = sum(len(path.read_text(encoding="utf-8").splitlines()) for path in command.glob("*.go"))
        if package not in measured and length > 30:
            print(f"FAIL {package}: no test runs it, and it has {length} lines")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
