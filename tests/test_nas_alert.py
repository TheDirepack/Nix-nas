"""Exercise the alert outbox against loopback stand-ins for Alertmanager, its bridge and ntfy."""

import base64
import contextlib
import fcntl
import http.server
import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import threading
import time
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
        self.bridge_status = 200
        self.rejected_title = None
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.requests.append((self.path, dict(self.headers), body))
                status = {"/api/v2/alerts": outer.alertmanager_status, "/hook": outer.bridge_status}.get(
                    self.path, outer.ntfy_status
                )
                if outer.rejected_title and outer.rejected_title in (self.headers["Title"] or body.decode()):
                    status = 400
                self.send_response(status)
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
            "NAS_ALERT_BRIDGE_URL": url + "/hook",
            "NAS_ALERT_NTFY_URL": url,
            "TEST_ALERTMANAGER_ACTIVE": "1",
            "TEST_BRIDGE_ACTIVE": "1",
            "TEST_ALERTMANAGER_INSTANCE": "first",
        }
        stub = self.root / "systemctl"
        stub.write_text(
            """#!/bin/sh
case "$*" in
  "is-active --quiet alertmanager.service") [ "$TEST_ALERTMANAGER_ACTIVE" = 1 ] ;;
  "is-active --quiet alertmanager-ntfy.service") [ "$TEST_BRIDGE_ACTIVE" = 1 ] ;;
  "show --property=InvocationID --value alertmanager.service") echo "$TEST_ALERTMANAGER_INSTANCE" ;;
  *) exit 64 ;;
esac
"""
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

    def submitted(self):
        return list((self.root / "queue").glob("*.submitted"))

    def paths(self):
        return [path for path, _, _ in self.requests]

    def expire(self, entry):
        """Move the end of the period of a submitted entry into the past."""
        event = entry.name.rsplit(".", 2)[0]
        entry.rename(entry.with_name(f"{event}.{int(time.time()) - 10}.submitted"))

    def test_online_submits_once_and_leaves_delivery_to_alertmanager(self):
        self.unlock()
        self.alert('Job "alpha" failed', "See the journal.\nSecond line.")
        self.alert("--flush")
        self.assertEqual(self.pending(), [])
        self.assertEqual(len(self.submitted()), 1)
        self.assertEqual(self.paths(), ["/api/v2/alerts"])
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
        self.assertEqual(self.paths(), ["/test-topic"])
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
        self.assertEqual(self.paths(), ["/api/v2/alerts", "/api/v2/alerts"])
        self.assertEqual(json.loads(self.requests[1][2])[0]["annotations"]["summary"], "Legacy alert")

    def test_connection_refused_uses_ntfy(self):
        self.unlock()
        with socket.socket() as closed_listener:
            closed_listener.bind(("127.0.0.1", 0))
            self.env["NAS_ALERTMANAGER_URL"] = f"http://127.0.0.1:{closed_listener.getsockname()[1]}/api/v2/alerts"
            self.alert("Listener unavailable", "The unit started before its HTTP listener.")
        self.assertEqual(self.pending(), [])
        self.assertEqual(self.paths(), ["/test-topic"])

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
        self.assertEqual(self.paths(), ["/api/v2/alerts"] * 3)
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
        self.assertEqual(self.paths(), ["/test-topic", "/api/v2/alerts"])

    def test_restarted_alertmanager_gets_its_alerts_back(self):
        self.alert("Disk alert", "Power fails before the notification.")
        self.env["TEST_ALERTMANAGER_ACTIVE"] = "0"
        self.alert("--flush")
        self.env.update(TEST_ALERTMANAGER_ACTIVE="1", TEST_ALERTMANAGER_INSTANCE="second")
        self.alertmanager_status = 503
        self.alert("--flush", status=1)
        self.alertmanager_status = 200
        self.alert("--flush")
        self.alert("--flush")
        self.assertEqual(self.paths(), ["/api/v2/alerts"] * 3)
        # The same labels and times make it the same alert, so it is not notified twice.
        self.assertEqual(len({body for _, _, body in self.requests}), 1)
        self.assertEqual(len(self.submitted()), 1)

    def test_expired_alert_is_removed_only_if_alertmanager_had_it_until_then(self):
        self.alert("Disk alert", "The NAS stays locked for longer than a day.")
        self.expire(*self.submitted())
        self.env["TEST_ALERTMANAGER_INSTANCE"] = "second"
        self.alert("--flush")
        first, second = (json.loads(body)[0] for _, _, body in self.requests)
        self.assertEqual(first["labels"], second["labels"])
        self.assertGreater(second["endsAt"], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        self.expire(*self.submitted())
        self.alert("--flush")
        self.assertEqual(self.submitted(), [])
        self.assertEqual(len(self.requests), 2)

    def test_stopped_bridge_uses_ntfy(self):
        self.unlock()
        self.env["TEST_BRIDGE_ACTIVE"] = "0"
        self.alert("Bridge alert", "Alertmanager could not deliver this.")
        self.assertEqual(self.paths(), ["/test-topic"])
        self.assertEqual(self.pending() + self.submitted(), [])

    def test_failures_of_the_alert_pipeline_never_depend_on_it(self):
        self.unlock()
        self.ntfy_status = 503
        units = ["alertmanager.service", "alertmanager-ntfy.service", "nas-alertmanager-ntfy-config.service"]
        for unit in units:
            self.alert("--unit-failed", unit)
        self.alert("--unit-failed", "nas-doctor.service")
        self.assertEqual(self.paths().count("/api/v2/alerts"), 1)
        self.assertEqual(len(self.pending()), 3)
        self.requests.clear()
        self.ntfy_status = 200
        self.alert("--flush")
        self.assertEqual(self.paths(), ["/test-topic"] * 3)
        self.assertEqual(
            [headers["Title"] for _, headers, _ in self.requests],
            [f"NAS health check failed: {unit}" for unit in units],
        )

    def test_permanently_rejected_alert_does_not_block_the_queue(self):
        self.rejected_title = "Poison"
        self.unlock()
        for active, path in (("1", "/api/v2/alerts"), ("0", "/test-topic")):
            with self.subTest(path=path):
                self.requests.clear()
                self.env["TEST_ALERTMANAGER_ACTIVE"] = active
                for name, title in (("1.pending", "Poison"), ("2.pending", "Healthy")):
                    (self.root / "queue").mkdir(exist_ok=True)
                    (self.root / "queue" / name).write_text(f"{title}\nBody")
                result = self.alert("--flush")
                self.assertEqual(self.paths(), [path] * 2)
                self.assertIn("HTTP status 400", result.stderr)
                self.assertEqual(self.pending(), [])
        self.assertEqual(len(self.submitted()), 1)

    def test_entries_without_a_line_end_or_without_content_do_not_stop_the_queue(self):
        queue = self.root / "queue"
        queue.mkdir()
        (queue / "1.pending").write_text("")
        (queue / "2.pending").write_text("Title only")
        (queue / "3.pending").write_text("Complete\nWith a body.")
        self.alert("--flush")
        summaries = [json.loads(body)[0]["annotations"]["summary"] for _, _, body in self.requests]
        self.assertEqual(summaries, ["Title only", "Complete"])
        self.assertEqual(self.pending(), [])

    def test_event_is_queued_while_another_delivery_holds_the_lock(self):
        queue = self.root / "queue"
        queue.mkdir()
        with open(queue / "lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            producer = subprocess.Popen(
                ["bash", ROOT / "modules/nas/internal/nas-alert.sh", "Waiting", "Killed behind a slow delivery."],
                env=self.env,
            )
            deadline = time.monotonic() + 10
            while not self.pending() and time.monotonic() < deadline:
                time.sleep(0.01)
            producer.kill()
            producer.wait()
        self.assertEqual(len(self.pending()), 1)
        self.alert("--flush")
        self.assertEqual(len(self.submitted()), 1)

    def test_test_alert_reports_the_result_of_the_delivery(self):
        result = self.alert("--test")
        self.assertEqual(self.paths(), ["/hook"])
        payload = json.loads(self.requests[0][2])
        self.assertEqual(payload["alerts"][0]["annotations"]["summary"], "Test alert", result.stderr)
        self.bridge_status = 502
        self.alert("--test", status=1)
        self.env["TEST_BRIDGE_ACTIVE"] = "0"
        self.alert("--test", status=1)
        self.unlock()
        self.alert("--test")
        self.ntfy_status = 503
        self.alert("--test", status=1)
        self.assertEqual(self.paths(), ["/hook"] * 2 + ["/test-topic"] * 2)
        self.assertEqual(self.pending() + self.submitted(), [])

    def test_titles_reject_header_injection(self):
        self.alert("Injected\r\nX-NAS-Test: bad", "Must not send.", status=2)
        self.alert("Escape \x1b[2J", "Must not send.", status=2)
        self.assertEqual(self.pending(), [])
        self.assertEqual(self.requests, [])

    def test_legacy_alertmanager_pending_entries_keep_their_id(self):
        queue = self.root / "queue"
        queue.mkdir()
        for name in (
            "1740000000123456789.3aBcDe.alertmanager.pending",
            "1740000000123456790.aBcDeF.alertmanager.pending",
        ):
            (queue / name).write_text("Legacy alert\nFrom before upgrade.")
        (queue / "1740000000123456791.badname.submitted").write_text("Malformed\nIgnored safely.")
        result = self.alert("--flush")
        ids = sorted(json.loads(body)[0]["labels"]["event_id"] for _, _, body in self.requests)
        self.assertEqual(
            ids, ["1740000000123456789.3aBcDe", "1740000000123456790.aBcDeF", "1740000000123456791.badname"]
        )
        self.assertNotIn("value too great", result.stderr)
        self.assertEqual(self.pending(), [])
