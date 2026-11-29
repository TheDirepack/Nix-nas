from __future__ import annotations

import hashlib
import json
import os
import pty
import shutil
import subprocess
import threading
import time
import unittest

from tests.go_binaries import binary
from tests.nas_secrets_harness import Appliance, entries

PROMPT = b"KeePass database password: "
PASSWORD = b"fixture-password"


class ZfsKeyStagingTests(unittest.TestCase):
    def appliance(self, key: str) -> Appliance:
        app = Appliance(store=entries(**{"zfs-dataset-key": key}))
        self.addCleanup(app.close)
        app.write_store(app.entries(), password=PASSWORD.decode())
        return app

    def run_key_path(self, *, export: bool, fail_install: bool = False, tty: bool = False):
        key = "ab" * 32
        fingerprint = hashlib.sha256(key.encode()).hexdigest()
        app = self.appliance(key)
        work = app.root
        output = work / "recovery.key"
        command = "nas-zfs-export-recovery-key" if export else "nas-zfs-create-encrypted-dataset"
        argv = [str(binary("nas-zfs")), command]
        if export:
            argv.append(str(output))
            if fail_install:
                output.mkdir()
                (output / "marker").touch()

        stubs = {
            "id": 'test "$1" = -nG && echo "users nas-administrators"',
            "sudo": """
if [ "$1" = -v ]; then exit 0; fi
if [ "$1" = -n ]; then shift; fi
test "$1" = --
shift
if [ "${2:-}" = --publish-recovery-key ]; then
    staging=$("$REAL_MKTEMP" -d "$PWD/publisher.XXXXXX")
    trap 'rm -rf -- "$staging"' EXIT
    "$REAL_INSTALL" -T -m 0400 -- /dev/stdin "$staging/key"
    mv -fT -- "$staging/key" "$3"
else
    exec "$@"
fi
""",
            "mktemp": 'exec "$REAL_MKTEMP" "$PWD/runtime.XXXXXX"',
            "install": """
test "${FAIL_INSTALL:-0}" = 0 || exit 92
test "$*" = "-T -m 0400 -o 0 -g 0 -- /dev/stdin ${10}"
exec "$REAL_INSTALL" -T -m 0400 -- /dev/stdin "${10}"
""",
            "zfs": """
printf '%s\n' "$*" >> zfs.log
case "$1:${5:-}" in
  list:*) test "$2" = -H && test "$3" = -o ;;
  get:encryption) echo aes-256-gcm ;;
  get:encryptionroot) echo tank/nas ;;
  get:keyformat) echo hex ;;
  get:keylocation) echo file:///run/nas-secrets/zfs/key ;;
  get:org.nixos:key) echo "$TEST_FINGERPRINT" ;;
  get:mounted) echo no ;;
  create:*)
    key_path="${8#keylocation=file://}"
    test "$(sha256sum "$key_path" | cut -d ' ' -f 1)" = "$TEST_FINGERPRINT"
    test "$(stat -c '%a' "$key_path")" = 400
    ;;
esac
""",
            "zpool": 'test "$*" = "list -H tank"',
        }
        for name, body in stubs.items():
            path = app.bin / name
            path.write_text(f"#!/bin/sh\nset -eu\n{body}\n", encoding="utf-8")
            path.chmod(0o700)

        env = app.env(
            NAS_ZFS_CONFIG=json.dumps(
                {
                    "Dataset": "tank/nas",
                    "Pool": "tank",
                    "Mountpoint": "/tank",
                    "Algorithm": "aes-256-gcm",
                    "Encryption": True,
                    "KeyFile": "/run/nas-secrets/zfs/key",
                    "FingerprintProperty": "org.nixos:key",
                    **{field: str(app.bin / field.lower()) for field in ("ZFS", "Zpool", "ID", "Mktemp", "Install")},
                    "Remove": shutil.which("rm"),
                }
            ),
            TEST_FINGERPRINT=fingerprint,
            FAIL_INSTALL="1" if fail_install else "0",
            REAL_INSTALL=shutil.which("install") or "",
            REAL_MKTEMP=shutil.which("mktemp") or "",
        )
        if tty:
            result, password_sent, _ = self._run_on_terminal(argv, work, env, timeout=20)
            self.assertTrue(password_sent, "interactive reader never displayed its prompt")
            self.assertIn(PROMPT.decode(), result.stdout)
            self.assertNotIn(PASSWORD.decode(), result.stdout)
        else:
            result = subprocess.run(
                argv, cwd=work, input=PASSWORD.decode() + "\n", capture_output=True, text=True, timeout=20, env=env
            )
        self.assertEqual(list(work.glob("runtime.*")), [])
        if export:
            if result.returncode == 0:
                self.assertEqual(output.read_text(), key)
                self.assertEqual(output.stat().st_mode & 0o777, 0o400)
            elif fail_install:
                self.assertTrue((output / "marker").is_file())
            else:
                self.assertFalse(output.exists())
            self.assertEqual(list(work.glob("publisher.*")) + list(work.glob(".nas-zfs-key-*")), [])
        elif result.returncode == 0:
            self.assertIn(f"org.nixos:key={fingerprint}", (work / "zfs.log").read_text())
        self.assertNotIn(key, result.stdout + result.stderr)
        return result

    def _run_on_terminal(self, argv, cwd, env, timeout, capture_stdout=False):
        """Type the password after the production reader disables terminal echo."""
        master, slave = pty.openpty()
        proc = subprocess.Popen(
            argv,
            stdin=slave,
            stdout=subprocess.PIPE if capture_stdout else slave,
            stderr=slave,
            cwd=cwd,
            env=env,
        )
        os.close(slave)
        chunks = []

        def drain():
            while True:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                if proc.poll() is not None:
                    while True:
                        try:
                            extra = os.read(master, 4096)
                        except OSError:
                            break
                        if not extra:
                            break
                        chunks.append(extra)
                    break

        thread = threading.Thread(target=drain, daemon=True)
        thread.start()

        password_sent = False
        deadline = time.time() + timeout
        while time.time() < deadline and not password_sent:
            if PROMPT in b"".join(chunks):
                try:
                    os.write(master, PASSWORD + b"\n")
                except OSError:
                    pass
                password_sent = True
            time.sleep(0.01)

        if not password_sent:
            # Unblock a reader that may be waiting on the terminal so the
            # process can terminate instead of hanging the test.
            try:
                os.close(master)
            except OSError:
                pass

        captured = b""
        if capture_stdout and proc.stdout is not None:
            captured = proc.stdout.read()
            proc.stdout.close()
        proc.wait(timeout=timeout)
        thread.join(timeout=5)
        try:
            os.close(master)
        except OSError:
            pass

        transcript = b"".join(chunks).decode(errors="replace")
        result = subprocess.CompletedProcess(
            args=argv,
            returncode=proc.returncode,
            stdout=transcript,
            stderr="",
        )
        return result, password_sent, captured

    def test_bootstrap_streams_key_without_an_operator_tempfile(self):
        result = self.run_key_path(export=False)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_export_streams_key_without_an_operator_tempfile(self):
        result = self.run_key_path(export=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bootstrap_interactive_tty_exercises_reader_prompt(self):
        result = self.run_key_path(export=False, tty=True)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_export_interactive_tty_exercises_reader_prompt(self):
        result = self.run_key_path(export=True, tty=True)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_interactive_reader_writes_only_the_key_to_stdout(self):
        """A password prompt must not contaminate the captured ZFS key."""
        key = "cd" * 32
        app = self.appliance(key)
        result, password_sent, captured = self._run_on_terminal(
            [str(binary("nas-secrets")), "show-zfs-key"],
            app.root,
            app.env(),
            timeout=20,
            capture_stdout=True,
        )
        self.assertTrue(password_sent, "reader never displayed its prompt")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(PROMPT.decode(), result.stdout)
        self.assertEqual(captured.decode(), key)

    def test_failed_install_cleans_runtime_key_and_returns_failure(self):
        for export in (False, True):
            with self.subTest(export=export):
                result = self.run_key_path(export=export, fail_install=True)
                self.assertEqual(result.returncode, 1 if export else 92, result.stderr)

    def test_export_rejects_relative_paths_with_the_installed_diagnostic(self):
        result = subprocess.run(
            [str(binary("nas-zfs")), "nas-zfs-export-recovery-key", "../escape"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("The output path must be absolute.", result.stderr)


if __name__ == "__main__":
    unittest.main()
