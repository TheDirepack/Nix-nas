from __future__ import annotations

import json
import pathlib
import subprocess
import tempfile
import unittest

from tests.go_binaries import binary


class V2SessionRuntimeTests(unittest.TestCase):
    def descriptor(self, root: pathlib.Path, *, user_scoped: bool = False) -> pathlib.Path:
        storage = root / ("users" if user_scoped else "instances")
        storage.mkdir()
        path = root / "descriptors/code-agent.session.json"
        path.parent.mkdir()
        for tool in ("podman", "systemctl", "systemd-run"):
            executable = root / tool
            executable.write_text('#!/bin/sh\nprintf "%s\\n" "${0##*/}" "$@"\n')
            executable.chmod(0o700)
        token = "{user}" if user_scoped else "{instance}"
        path.write_text(
            json.dumps(
                {
                    "schemaVersion": 3,
                    "serviceId": "code-agent",
                    "podman": str(root / "podman"),
                    "systemctl": str(root / "systemctl"),
                    "systemdRun": str(root / "systemd-run"),
                    "targetUnit": "nas-v2-session-code-agent.target",
                    "requires": ["nas-v2-session-code-agent.target", "nas-v2-snet-code-agent-network.service"],
                    "after": ["nas-v2-session-code-agent.target", "nas-v2-snet-code-agent-network.service"],
                    "requiresUser": user_scoped,
                    "image": "example.invalid/agent:1",
                    "command": ["agent", "serve"],
                    "runArgs": ["--pull=missing", "--network=none"],
                    "volumeTemplates": [
                        {
                            "root": str(storage),
                            "sourceTemplate": str(storage / token),
                            "target": "/workspace",
                            "access": "rw",
                            "scope": "user" if user_scoped else "instance",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        return path

    def invoke(self, root: pathlib.Path, action: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [binary("nas-v2"), "session", action, *args],
            cwd=root,
            capture_output=True,
            timeout=10,
            text=True,
            check=False,
        )

    def start(self, descriptor: pathlib.Path, instance: str, *flags: str) -> subprocess.CompletedProcess[str]:
        return self.invoke(
            descriptor.parent.parent,
            "start",
            "code-agent",
            instance,
            "--projection-root",
            str(descriptor.parent.parent),
            *flags,
        )

    def test_unknown_action_prints_session_usage(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            help_result = self.invoke(root, "--help")
            rejected = self.invoke(root, "--unknown-option")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("usage: nas-managed-session", help_result.stdout)
        self.assertEqual(rejected.returncode, 2)
        self.assertEqual(rejected.stdout, "")
        self.assertIn(help_result.stdout, rejected.stderr)

    def test_instance_volume_substitution_stays_shell_free(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            descriptor = self.descriptor(root)
            result = self.start(descriptor, "work-01")
            self.assertEqual(result.returncode, 0, result.stderr)
            argv = result.stdout.splitlines()
            self.assertIn("nas-v2-session-code-agent-work-01", argv)
            self.assertIn(f"{root / 'instances/work-01'}:/workspace:rw", argv)
            self.assertEqual(argv[-3:], ["example.invalid/agent:1", "agent", "serve"])

    def test_user_scoped_volume_requires_and_substitutes_authenticated_user(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            descriptor = self.descriptor(root, user_scoped=True)
            missing_user = self.start(descriptor, "work-01")
            self.assertEqual(missing_user.returncode, 2)
            self.assertIn("requires --user", missing_user.stderr)
            result = self.start(descriptor, "work-01", "--user", "alice@example.com")
            self.assertEqual(result.returncode, 0, result.stderr)
            argv = result.stdout.splitlines()
            self.assertIn(f"{root / 'users/alice@example.com'}:/workspace:rw", argv)
            self.assertIn("io.nixos-nas.v2.user=alice@example.com", argv)
            self.assertNotIn("alice@example.com", argv[argv.index("--unit") + 1])

    def test_volume_template_access_and_scope_must_be_strings(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            path = self.descriptor(root)
            original = path.read_text(encoding="utf-8")
            for field, value in (("access", None), ("access", 1), ("scope", None), ("scope", ["instance"])):
                with self.subTest(field=field, value=value):
                    document = json.loads(original)
                    document["volumeTemplates"][0][field] = value
                    path.write_text(json.dumps(document), encoding="utf-8")
                    result = self.start(path, "work-01")
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("volume template fields are invalid", result.stderr)
                    self.assertEqual(result.stdout, "")

    def test_instance_and_user_identifiers_reject_systemd_and_path_metacharacters(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            path = self.descriptor(root)
            for value in ("../escape", "bad/name", "name@unit", "UPPER", "x y", ""):
                with self.subTest(instance=value):
                    result = self.invoke(root, "cleanup", "--config", str(path), f"--instance={value}")
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("instance identifier", result.stderr)
            for value in ("../escape", "bad/name", "x y", "", ".."):
                with self.subTest(user=value):
                    result = self.start(path, "valid", f"--user={value}")
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("user identifier", result.stderr)

    def test_existing_symlink_cannot_escape_instance_storage_root(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            path = self.descriptor(root)
            outside = root / "outside"
            outside.mkdir()
            (root / "instances/escape").symlink_to(outside)
            result = self.start(path, "escape")
            self.assertEqual(result.returncode, 2)
            self.assertIn("escapes its declared storage root", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_transient_start_runs_podman_directly_under_systemd(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            path = self.descriptor(root, user_scoped=True)
            result = self.start(path, "abc1", "--user", "alice")
            self.assertEqual(result.returncode, 0, result.stderr)
            argv = result.stdout.splitlines()
            self.assertEqual(argv[0], "systemd-run")
            self.assertIn("--property=KillMode=mixed", argv)
            self.assertIn("--property=TimeoutStopSec=45s", argv)
            self.assertIn("--property=PartOf=nas-v2-session-code-agent.target", argv)
            self.assertEqual(argv[argv.index("--") + 1 : argv.index("--") + 3], [str(root / "podman"), "run"])
            container = argv[argv.index("--name") + 1]
            self.assertIn(f"--property=ExecStopPost={root / 'podman'} rm --force --ignore {container}", argv)
            self.assertNotIn("--user", argv)
            self.assertFalse(any(item.startswith("--uid=") for item in argv))

    def test_stop_and_restart_call_only_the_session_owner_and_container(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            path = self.descriptor(root)
            stop = self.invoke(root, "stop", "--config", str(path), "--instance", "demo")
            self.assertEqual(stop.returncode, 0, stop.stderr)
            self.assertEqual(
                stop.stdout.splitlines(),
                ["podman", "stop", "--ignore", "--time", "10", "nas-v2-session-code-agent-demo"],
            )
            restart = self.invoke(root, "restart", "code-agent", "demo", "--projection-root", str(root))
            self.assertEqual(restart.returncode, 0, restart.stderr)
            self.assertEqual(
                restart.stdout.splitlines()[:9],
                [
                    "systemctl",
                    "stop",
                    "nas-v2-session-code-agent@demo.service",
                    "podman",
                    "rm",
                    "--force",
                    "--ignore",
                    "nas-v2-session-code-agent-demo",
                    "systemd-run",
                ],
            )

    def test_descriptor_path_is_derived_from_safe_service_id(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            path = self.descriptor(root)
            unsafe = self.invoke(root, "start", "../escape", "demo", "--projection-root", str(root))
            self.assertEqual(unsafe.returncode, 2)
            document = json.loads(path.read_text())
            document["serviceId"] = "other"
            path.write_text(json.dumps(document))
            mismatched = self.start(path, "demo")
            self.assertEqual(mismatched.returncode, 2)
            self.assertIn("owner does not match", mismatched.stderr)


if __name__ == "__main__":
    unittest.main()
