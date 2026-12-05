from __future__ import annotations

import json
import pathlib
import socket
import subprocess
import tempfile
import threading
import unittest

from tests.go_binaries import binary


class V2ReadinessTests(unittest.TestCase):
    def run_probe(self, probe, *, systemctl="systemctl", interval_ms=50):
        with tempfile.TemporaryDirectory() as directory:
            descriptor = pathlib.Path(directory) / "readiness.json"
            descriptor.write_text(
                json.dumps({"timeoutSeconds": 1, "intervalMilliseconds": interval_ms, "probes": [probe]}),
                encoding="utf-8",
            )
            return subprocess.run(
                [binary("nas-v2"), "readiness", "--config", descriptor, "--systemctl", systemctl],
                capture_output=True,
                text=True,
                check=False,
                timeout=6,
            )

    def test_http_readiness_uses_status_without_reading_body_or_following_redirect(self):
        release = threading.Event()
        request = []
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)

            def serve():
                connection, _address = listener.accept()
                with connection:
                    request.append(connection.recv(4096))
                    connection.sendall(
                        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/never\r\nContent-Length: 100\r\n\r\n"
                    )
                    release.wait(5)

            worker = threading.Thread(target=serve)
            worker.start()
            try:
                port = listener.getsockname()[1]
                result = self.run_probe({"type": "http", "url": f"http://127.0.0.1:{port}/health?q=1"})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(request[0].startswith(b"GET /health?q=1 HTTP/1.1\r\n"))
            finally:
                release.set()
                worker.join(6)

    def test_tcp_probe_connects_to_declared_port(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            result = self.run_probe({"type": "tcp", "port": listener.getsockname()[1]})
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_existing_path_is_ready_and_missing_path_respects_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "ready"
            result = self.run_probe({"type": "path", "path": str(path)}, interval_ms=60_000)
            self.assertEqual(result.returncode, 2)
            self.assertIn("timed out after 1 seconds", result.stderr)
            path.touch()
            result = self.run_probe({"type": "path", "path": str(path)})
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_systemd_probe_uses_fixed_arguments_and_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            systemctl = pathlib.Path(directory) / "systemctl"
            systemctl.write_text(
                '#!/bin/sh\n[ "$#" -eq 4 ] && [ "$*" = "is-active --quiet -- demo.service" ]\n',
                encoding="utf-8",
            )
            systemctl.chmod(0o755)
            result = self.run_probe({"type": "systemd", "unit": "demo.service"}, systemctl=str(systemctl))
            self.assertEqual(result.returncode, 0, result.stderr)
            systemctl.write_text("#!/bin/sh\nexec sleep 10\n", encoding="utf-8")
            result = self.run_probe({"type": "systemd", "unit": "demo.service"}, systemctl=str(systemctl))
            self.assertEqual(result.returncode, 2)
            self.assertIn("timed out", result.stderr)

    def test_invalid_probes_are_rejected_without_echoing_credentials(self):
        secret_url = "http://user:secret@127.0.0.1:8080/health"
        for probe in (
            {"type": "path", "path": "../ready"},
            {"type": "systemd", "unit": "--help"},
            {"type": "tcp", "port": 65536},
            {"type": "http", "url": secret_url},
            {"type": "http", "url": "http://127.0.0.1:8080/health#secret"},
            {"type": "http", "url": "file:///etc/shadow"},
            {"type": "http", "url": "javascript:alert(1)"},
            {"type": "http", "url": "http:///nohost"},
            {"type": "http", "url": "http://127.0.0.1:99999/health"},
            {"type": "http", "url": "http://127.0.0.1:0/health"},
        ):
            with self.subTest(probe=probe):
                result = self.run_probe(probe)
                self.assertEqual(result.returncode, 2)
                self.assertIn("probe 1:", result.stderr)
                self.assertNotIn("secret", result.stderr)
