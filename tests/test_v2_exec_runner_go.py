from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from tests.go_binaries import binary


class V2ExecRunnerTests(unittest.TestCase):
    def test_runner_replaces_its_process_and_preserves_argv_environment_and_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            descriptor = root / "exec.json"
            shell_text = f"hello; touch {root / 'shell-ran'}"
            descriptor.write_text(
                json.dumps(
                    {
                        "command": [
                            sys.executable,
                            "-c",
                            "import json, os, sys; "
                            "print(json.dumps([os.getpid(), os.getcwd(), sys.argv[1], "
                            "os.environ['BASE'], os.environ.get('SHOULD_BE_IGNORED')]))",
                            shell_text,
                        ],
                        "workingDirectory": directory,
                        "environment": {"SHOULD_BE_IGNORED": "value"},
                    }
                ),
                encoding="utf-8",
            )
            environment = {**os.environ, "BASE": "1"}
            environment.pop("SHOULD_BE_IGNORED", None)
            with subprocess.Popen(
                [binary("nas-v2"), "exec-runner", "--config", descriptor],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=environment,
                text=True,
            ) as runner:
                stdout, stderr = runner.communicate(timeout=10)
                self.assertEqual(runner.returncode, 0, stderr)
                self.assertEqual(json.loads(stdout), [runner.pid, directory, shell_text, "1", None])
            self.assertFalse((root / "shell-ran").exists())

    def test_runner_rejects_invalid_descriptors(self):
        with tempfile.TemporaryDirectory() as directory:
            descriptor = pathlib.Path(directory) / "exec.json"
            for value in (
                "null",
                "[]",
                "{}",
                '{"command":["echo","hello"]}',
                '{"command":["/"]}',
                '{"command":["/bin/../bin/echo"]}',
                '{"command":["/bin/true",""]}',
                '{"command":["/bin/true","\\u0000"]}',
                '{"command":["/bin/true"],"workingDirectory":"relative"}',
                '{"command":["/bin/true"],"workingDirectory":42}',
                '{"command":["/bin/true"]} {}',
            ):
                with self.subTest(value=value):
                    descriptor.write_text(value, encoding="utf-8")
                    result = subprocess.run(
                        [binary("nas-v2"), "exec-runner", "--config", descriptor],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=10,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("nas-v2 exec-runner:", result.stderr)
