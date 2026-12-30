"""Exercise the alert outbox against loopback Alertmanager and ntfy stand-ins."""

import base64
import contextlib
import http.server
import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


@unittest.skipUnless(
    all(shutil.which(tool) for tool in ("bash", "curl", "flock", "jq")), "needs bash, curl, flock and jq"
)
class NasAlertTests(unittest.TestCase):
    def setUp(self):
        stack = self.enterContext(contextlib.ExitStack())
        self.root = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.requests = []
        self.alertmanager_status = 200
        self.ntfy_status = 200
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.requests.append((self.path, dict(self.headers), body))
                self.send_response(outer.alertmanager_status if self.path == "/api/v2/alerts" else outer.ntfy_status)
                self.end_headers()

            def log_message(self, *_):
                pass

        server = stack.enter_context(http.server.HTTPServer(("127.0.0.1", 0), Handler))
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        stack.callback(thread.join)
        stack.callback(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}"
        self.env = {
            **os.environ,
            "PATH": f"{self.root}:{os.environ['PATH']}",
            "NAS_ALERT_HOST": "test-nas",
            "NAS_ALERT_QUEUE": str(self.root / "queue"),
            "NAS_ALERT_SECRETS": str(self.root / "secrets"),
            "NAS_ALERTMANAGER_URL": url + "/api/v2/alerts",
            "NAS_ALERT_NTFY_URL": url,
            "TEST_ALERTMANAGER_ACTIVE": "1",
        }
        stub = self.root / "systemctl"
        stub.write_text(
            '#!/bin/sh\n[ "$*" = "is-active --quiet alertmanager.service" ] && [ "$TEST_ALERTMANAGER_ACTIVE" = 1 ]\n'
        )
        stub.chmod(0o700)

    def unlock(self):
        secrets = self.root / "secrets"
        secrets.mkdir()
        (secrets / "ntfy-topic").write_text("test-topic\n")
        (secrets / "ntfy-admin-password").write_text('pass\\"word\n')

    def alert(self, *args, status=0):
        result = subprocess.run(
            ["bash", ROOT / "modules/nas/internal/nas-alert.sh", *args],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, status, result.stderr)
        return result

    def pending(self):
        return list((self.root / "queue").glob("*.pending"))

    def test_online_submits_once_and_leaves_delivery_to_alertmanager(self):
        self.unlock()
        self.alert('Job "alpha" failed', "See the journal.\nSecond line.")
        self.alert("--flush")
        self.assertEqual(self.pending(), [])
        self.assertEqual([request[0] for request in self.requests], ["/api/v2/alerts"])
        (event,) = json.loads(self.requests[0][2])
        self.assertEqual(event["labels"]["host"], "test-nas")
        self.assertEqual(event["annotations"]["summary"], 'Job "alpha" failed')
        self.assertIn("\nSecond line.", event["annotations"]["description"])

    def test_stopped_alertmanager_uses_ntfy_with_runtime_credentials(self):
        self.unlock()
        self.env["TEST_ALERTMANAGER_ACTIVE"] = "0"
        self.alert("Offline alert", "Disk needs attention.")
        self.env["TEST_ALERTMANAGER_ACTIVE"] = "1"
        self.alert("--flush")
        self.assertEqual(self.pending(), [])
        self.assertEqual([request[0] for request in self.requests], ["/test-topic"])
        _, headers, body = self.requests[0]
        self.assertEqual(headers["Title"], "Offline alert")
        self.assertEqual(base64.b64decode(headers["Authorization"].split()[1]), b'admin:pass\\"word')
        self.assertIn(b"Disk needs attention.", body)

    def test_locked_alert_waits_for_alertmanager_and_preserves_legacy_queue_format(self):
        self.env["TEST_ALERTMANAGER_ACTIVE"] = "0"
        self.alert("Locked alert", "Disk needs attention.")
        (self.root / "queue" / "old.pending").write_text("Legacy alert\nQueued before the update.")
        self.alert("--flush")
        self.assertEqual(len(self.pending()), 2)
        self.assertEqual(self.requests, [])
        self.unlock()
        self.env["TEST_ALERTMANAGER_ACTIVE"] = "1"
        self.alert("--flush")
        self.assertEqual(self.pending(), [])
        self.assertEqual([request[0] for request in self.requests], ["/api/v2/alerts", "/api/v2/alerts"])
        self.assertEqual(json.loads(self.requests[1][2])[0]["annotations"]["summary"], "Legacy alert")

    def test_connection_refused_uses_ntfy(self):
        self.unlock()
        with socket.socket() as closed_listener:
            closed_listener.bind(("127.0.0.1", 0))
            self.env["NAS_ALERTMANAGER_URL"] = f"http://127.0.0.1:{closed_listener.getsockname()[1]}/api/v2/alerts"
            self.alert("Listener unavailable", "The unit started before its HTTP listener.")
        self.assertEqual(self.pending(), [])
        self.assertEqual([request[0] for request in self.requests], ["/test-topic"])

    def test_unacknowledged_attempt_retries_with_same_labels_without_direct_delivery(self):
        self.unlock()
        self.alertmanager_status = 503
        self.alert("Retry alert", "Wait for Alertmanager.")
        self.alert("--flush", status=1)
        self.env["TEST_ALERTMANAGER_ACTIVE"] = "0"
        self.alert("--flush")
        self.assertEqual(len(self.pending()), 1)
        self.env["TEST_ALERTMANAGER_ACTIVE"] = "1"
        self.alertmanager_status = 200
        self.alert("--flush")
        self.assertEqual(self.pending(), [])
        self.assertEqual([request[0] for request in self.requests], ["/api/v2/alerts"] * 3)
        self.assertEqual(json.loads(self.requests[0][2])[0]["labels"], json.loads(self.requests[2][2])[0]["labels"])

    def test_failed_fallback_retains_event_for_alertmanager(self):
        self.unlock()
        self.env["TEST_ALERTMANAGER_ACTIVE"] = "0"
        self.ntfy_status = 503
        self.alert("Fallback unavailable", "Preserve the alert.")
        self.assertEqual(len(self.pending()), 1)
        self.env["TEST_ALERTMANAGER_ACTIVE"] = "1"
        self.alert("--flush")
        self.assertEqual(self.pending(), [])
        self.assertEqual([request[0] for request in self.requests], ["/test-topic", "/api/v2/alerts"])

    def test_titles_reject_header_injection(self):
        self.alert("Injected\r\nX-NAS-Test: bad", "Must not send.", status=2)
        self.assertEqual(self.pending(), [])
        self.assertEqual(self.requests, [])
