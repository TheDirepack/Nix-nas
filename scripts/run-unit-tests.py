#!/usr/bin/env python3
"""Run each Python test file in its own process with a deadline."""

from __future__ import annotations

import argparse
import concurrent.futures
import os
import pathlib
import re
import signal
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
# These need the real Caddy binary, which a source checkout may lack. The CI
# unit job provides it and sets NAS_REQUIRE_GO_BINARIES, so there they must run.
MAY_SKIP = (
    frozenset()
    if os.environ.get("NAS_REQUIRE_GO_BINARIES") == "1"
    else frozenset(
        {"test_caddy_sites.py", "test_proxy_policy.py", "test_setup_admin_gate.py", "test_v2_caddy_validate.py"}
    )
)


def github_error(title: str, detail: str) -> None:
    title, detail = (
        text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A") for text in (title, detail[-6000:])
    )
    print(f"::error title={title}::{detail}", file=sys.stderr)


def hermetic_environment(root: pathlib.Path) -> dict[str, str]:
    """Point every appliance path at a private directory; the host is not a NAS."""
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = os.pathsep.join(filter(None, (str(TESTS), env.get("PYTHONPATH"))))
    for key, value in {
        "NAS_STATE_ALLOW_UNPRIVILEGED": "1",
        "NAS_STATE_RUNTIME_ROOT": str(root / "state"),
        "NAS_STATE_ROLLBACK_ROOT": str(root / "rollback"),
        "NAS_STATE_RESTORE_JOURNAL": str(root / "rollback/restore-operation.json"),
        "NAS_SECRET_ROOT": str(root / "secrets"),
        "NAS_SETUP_STATE": str(root / "setup/state.json"),
        "NAS_SETUP_JOURNAL": str(root / "setup/first-start-journal.json"),
        "NAS_SETUP_STATE_ROOT": str(root / "setup"),
        "NAS_OPERATION_ROOT": str(root / "operations"),
        "NAS_OPERATION_GROUP": "users",
        "NAS_IDENTITY_LOCK": str(root / "identity-sync.lock"),
    }.items():
        env.setdefault(key, value)
    for name in ("rollback", "secrets", "setup", "operations"):
        (root / name).mkdir()
    (root / "secrets/ready").touch()
    (root / "setup/state.json").write_text("{}", encoding="utf-8")
    return env


def kill_group(pid: int) -> bool:
    """Kill the process group and report whether it still had a member."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        return False
    return True


def run_file(path: pathlib.Path, timeout: int, env: dict[str, str], quiet: bool) -> tuple[str, str]:
    """Return the failure title, empty after success, and the output."""
    command = [sys.executable, "-m", "unittest", "discover", "-s", str(TESTS), "-p", path.name]
    if (TESTS / "__init__.py").is_file():
        command += ["-t", str(ROOT)]
    if not quiet:
        command.append("-v")
    # A file, not a pipe: a leaked grandchild would keep a pipe open forever.
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=log, stderr=log, start_new_session=True)
        try:
            process.wait(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
        time.sleep(0.05)  # helpers of a finished test may still be exiting
        leaked = kill_group(process.pid)
        process.wait()
        log.seek(0)
        output = log.read().decode(errors="replace")
    ran = int(match[1]) if (match := re.search(r"^Ran (\d+) tests? in", output, re.MULTILINE)) else 0
    skipped = int(match[1]) if (match := re.search(r"^OK \(.*?skipped=(\d+)", output, re.MULTILINE)) else 0
    if timed_out:
        return "Unit test timeout", f"exceeded {timeout}s\n{output}"
    # unittest exits 5 when it found no test.
    if process.returncode != 0 and (ran or process.returncode != 5):
        return "Unit test failure", output
    if leaked:
        return "Leaked process", output + "\nthe test left a process running\n"
    # A skip of a whole class counts as skipped, but not as run.
    if ran <= skipped and path.name not in MAY_SKIP:
        return "No test ran", ("all discovered tests were skipped\n" if skipped else "no tests discovered\n") + output
    return "", f"{max(ran - skipped, 0)} of {ran} test(s) ran"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=180, help="maximum seconds for one test file")
    parser.add_argument("--pattern", default="test_*.py", help="test filename glob")
    parser.add_argument("--quiet", action="store_true", help="do not name every test")
    parser.add_argument("--jobs", type=int, default=4, help="test files to run at the same time")
    args = parser.parse_args()
    files = sorted(TESTS.glob(args.pattern))
    if not files:
        parser.error(f"no test files matched {args.pattern!r}")

    started = time.monotonic()
    failures: dict[str, tuple[str, str]] = {}
    with tempfile.TemporaryDirectory(prefix="nas-test-") as root:
        env = hermetic_environment(pathlib.Path(root))
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            running = {pool.submit(run_file, path, args.timeout, env, args.quiet): path.name for path in files}
            for future in concurrent.futures.as_completed(running):
                name, (title, output) = running[future], future.result()
                print(f"FAIL {name}: {title}" if title else f"PASS {name}: {output}", flush=True)
                if title:
                    failures[name] = (title, output)
    for name, (title, output) in sorted(failures.items()):
        print(f"--- {name} ---\n{output[-16000:]}", file=sys.stderr)
        github_error(f"{title}: {name}", output)
    seconds = time.monotonic() - started
    if failures:
        print(f"unit suite failed: {len(failures)} of {len(files)} files in {seconds:.0f}s", file=sys.stderr)
        return 124 if any(title == "Unit test timeout" for title, _ in failures.values()) else 1
    print(f"unit suite passed: {len(files)} files in {seconds:.0f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
