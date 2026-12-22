from __future__ import annotations

import importlib.util
import pathlib
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr
from io import StringIO
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_authz():
    selenium = types.ModuleType("selenium")
    webdriver = types.ModuleType("selenium.webdriver")
    common = types.ModuleType("selenium.common")
    exceptions = types.ModuleType("selenium.common.exceptions")
    webdriver_common = types.ModuleType("selenium.webdriver.common")
    by = types.ModuleType("selenium.webdriver.common.by")
    chrome = types.ModuleType("selenium.webdriver.chrome")
    chrome_service = types.ModuleType("selenium.webdriver.chrome.service")
    support = types.ModuleType("selenium.webdriver.support")
    support_ui = types.ModuleType("selenium.webdriver.support.ui")

    class DummyChrome:
        pass

    class DummyChromeOptions:
        def __init__(self):
            self.arguments: list[str] = []

        def set_capability(self, *_args, **_kwargs):
            pass

        def add_argument(self, argument, *_args, **_kwargs):
            self.arguments.append(argument)

    class DummyService:
        def __init__(self, **_kwargs):
            pass

    class DummyBy:
        CSS_SELECTOR = "css selector"
        TAG_NAME = "tag name"

    class DummyWait:
        def __init__(self, *_args, **_kwargs):
            pass

    class DummySeleniumError(Exception):
        pass

    setattr(webdriver, "Chrome", DummyChrome)
    setattr(webdriver, "ChromeOptions", DummyChromeOptions)
    setattr(chrome_service, "Service", DummyService)
    setattr(exceptions, "NoSuchElementException", DummySeleniumError)
    setattr(exceptions, "TimeoutException", DummySeleniumError)
    setattr(exceptions, "WebDriverException", DummySeleniumError)
    setattr(by, "By", DummyBy)
    setattr(support_ui, "WebDriverWait", DummyWait)
    setattr(selenium, "webdriver", webdriver)
    setattr(common, "exceptions", exceptions)
    setattr(webdriver_common, "by", by)
    setattr(support, "ui", support_ui)

    replacements = {
        "selenium": selenium,
        "selenium.webdriver": webdriver,
        "selenium.webdriver.chrome": chrome,
        "selenium.webdriver.chrome.service": chrome_service,
        "selenium.common": common,
        "selenium.common.exceptions": exceptions,
        "selenium.webdriver.common": webdriver_common,
        "selenium.webdriver.common.by": by,
        "selenium.webdriver.support": support,
        "selenium.webdriver.support.ui": support_ui,
    }
    with mock.patch.dict(sys.modules, replacements):
        spec = importlib.util.spec_from_file_location(
            "nas_browser_authz_tested", ROOT / "tests" / "browser" / "authz.py"
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
    return module


class BrowserAuthzInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.authz = load_authz()

    def test_dynamic_oci_route_requires_exact_live_response_or_explicit_denial(self):
        for allowed, status, body, accepted in (
            (True, 200, "nas-v2-oci-v2\n", True),
            (True, 200, "unrelated app", False),
            (True, 302, "login", False),
            (False, 403, "Forbidden", True),
            (False, 200, "nas-v2-oci-v2", False),
            (False, 503, "unavailable", False),
            (False, 403, "nas-v2-oci-v2", False),
        ):
            with (
                self.subTest(allowed=allowed, status=status, body=body),
                mock.patch.object(self.authz, "browser") as browser,
                mock.patch.object(self.authz, "login") as login,
                mock.patch.object(self.authz, "close_browser") as close,
                mock.patch.object(
                    self.authz, "authenticated_https_request", return_value={"status": status, "body": body}
                ),
            ):
                if accepted:
                    self.authz.verify_oci_route_account("https://nas-test.local", "baseline", "password", allowed)
                else:
                    with self.assertRaises(RuntimeError):
                        self.authz.verify_oci_route_account("https://nas-test.local", "baseline", "password", allowed)
                login.assert_called_once_with(
                    browser.return_value, "https://nas-test.local", "baseline", "password", "/vm-oci-probe/"
                )
                close.assert_called_once_with(browser.return_value)

    def test_dynamic_oci_grant_is_revoked_even_if_granted_request_fails(self):
        def probe(_origin, username, _password, allowed):
            if username == "baseline" and allowed:
                raise RuntimeError("granted app request failed")

        with (
            mock.patch.object(self.authz, "verify_oci_route_account", side_effect=probe),
            mock.patch.object(self.authz, "assign_application_capabilities") as assign,
            self.assertRaisesRegex(RuntimeError, "granted app request failed"),
        ):
            self.authz.verify_oci_authorization("https://nas-test.local", "admin", "baseline", "alice")
        self.assertEqual(assign.call_count, 2)
        for call in assign.call_args_list:
            self.assertEqual(call.kwargs["scope"], ["application.vm-oci-probe.access"])
        self.assertEqual(assign.call_args_list[0].args[-1], ["application.vm-oci-probe.access"])
        self.assertEqual(assign.call_args_list[1].args[-1], [])

    @staticmethod
    def secret(root: pathlib.Path, name: str, value: str) -> pathlib.Path:
        path = root / name
        path.write_text(value + "\n", encoding="utf-8")
        path.chmod(0o600)
        return path

    def test_first_rejects_hidden_and_stale_matches_before_visible_shadow_match(self) -> None:
        driver = mock.Mock()
        hidden = mock.Mock()
        hidden.is_displayed.return_value = False
        stale = mock.Mock()
        stale.is_displayed.side_effect = self.authz.WebDriverException("replaced")
        visible = mock.Mock()
        visible.is_displayed.return_value = True
        driver.find_element.return_value = hidden
        outer, nested = mock.Mock(), mock.Mock()
        outer.find_element.return_value = stale
        nested.find_element.return_value = visible
        driver.execute_script.return_value = [outer, nested]
        driver.find_elements.return_value = []
        self.assertIs(self.authz.first(driver, ["input"]), visible)
        hidden.is_displayed.assert_called_once()
        stale.is_displayed.assert_called_once()
        visible.is_displayed.assert_called_once()

    def test_cockpit_protected_restart_only_cli_requires_administrator_and_restarts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            password = self.secret(pathlib.Path(temporary), "administrator", "administrator-secret")
            argv = ["authz.py", "--cockpit-protected-restart-only", "--administrator-password-file", str(password)]
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.object(
                    self.authz, "run_cockpit_protected_restart", return_value="transport-closed"
                ) as restart,
                redirect_stderr(StringIO()),
            ):
                self.assertEqual(self.authz.main(), 0)
            with (
                mock.patch.object(sys, "argv", ["authz.py", "--cockpit-protected-restart-only"]),
                mock.patch.object(self.authz, "run_cockpit_protected_restart") as missing,
                redirect_stderr(StringIO()),
            ):
                with self.assertRaises(SystemExit):
                    self.authz.main()
        restart.assert_called_once_with("https://nas-test.local", "nasadmin", "administrator-secret")
        missing.assert_not_called()

    def test_protected_restart_outcome_rejects_api_failures_and_accepts_only_known_endings(self) -> None:
        outcome = self.authz.protected_restart_outcome
        self.assertIsNone(outcome("Operations\nOperation coordinator\n{}"))
        self.assertEqual(
            outcome('Operation completed.\n{\n  "action": "protected-restart",\n  "ok": true\n}'), "completed"
        )
        for closed in (
            "Operation failed\nServer has closed the connection.",
            "Server has closed the connection.",
            "This site can't be reached\nERR_CONNECTION_RESET",
            "Operation failed\ndisconnected",
        ):
            with self.subTest(closed=closed):
                self.assertEqual(outcome(closed), "transport-closed")
        self.assertIsNone(outcome('Operation coordinator\n{"state": "disconnected"}'))
        for failure in (
            "Operation failed\nnas-cockpit-api: Operation failed (reference 0123456789ab)",
            "Operation failed\nnas-cockpit-api: Another privileged operation conflicts with protected-restart",
        ):
            with self.subTest(failure=failure), self.assertRaisesRegex(RuntimeError, "API failure"):
                outcome(failure)
        self.assertIsNone(outcome("Operation failed\nPermission denied"))
        self.assertIsNone(outcome('Operation completed.\n{"action": "identity-sync"}'))

    def test_identity_xss_only_cli_requires_and_verifies_hostile_display_name(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            password = self.secret(pathlib.Path(temporary), "alice", "alice-secret")
            driver = mock.MagicMock()
            with (
                mock.patch.object(
                    sys,
                    "argv",
                    ["authz.py", "--identity-xss-only", "--alice-password-file", str(password)],
                ),
                mock.patch.object(self.authz, "browser", return_value=driver),
                mock.patch.object(self.authz, "login") as login,
                mock.patch.object(self.authz, "verify_no_identity_markup_injection") as injection,
            ):
                self.assertEqual(self.authz.main(), 0)

        login.assert_called_once_with(driver, "https://nas-test.local", "alice", "alice-secret")
        injection.assert_called_once_with(driver, "alice", require_hostile_display_name=True)
        driver.quit.assert_called_once_with()

    def test_cockpit_destination_rejects_chrome_http_error_page(self) -> None:
        driver = mock.Mock()
        driver.current_url = "https://nas-test.local/cockpit/"
        driver.page_source = "Access was denied HTTP ERROR 403 Reload"
        driver.find_elements.return_value = []
        self.assertFalse(self.authz.cockpit_destination_loaded(driver, "https://nas-test.local"))

    def test_cockpit_login_restarts_one_persistently_denied_session(self) -> None:
        driver = mock.Mock()
        driver.current_url = "https://nas-test.local/cockpit/"
        driver.find_elements.return_value = []
        pages = iter(["HTTP ERROR 403", "HTTP ERROR 403", "Cockpit"])
        driver.get.side_effect = lambda _url: setattr(driver, "page_source", next(pages))
        wait = mock.Mock()
        wait.until.side_effect = lambda predicate: predicate(driver)
        with (
            mock.patch.object(self.authz, "login") as login,
            mock.patch.object(self.authz, "WebDriverWait", return_value=wait),
            mock.patch.object(self.authz, "COCKPIT_ROUTE_RETRY_ATTEMPTS", 2),
            mock.patch.object(self.authz, "reset_browser_session") as reset_session,
            mock.patch.object(self.authz.time, "sleep"),
        ):
            self.authz.cockpit_login(driver, "https://nas-test.local", "nasadmin", "secret")

        self.assertEqual(login.call_count, 2)
        reset_session.assert_called_once_with(driver, "https://nas-test.local")
        self.assertEqual(driver.get.call_count, 3)

    def test_cockpit_login_fails_closed_after_persistent_denial(self) -> None:
        driver = mock.Mock()
        driver.current_url = "https://nas-test.local/cockpit/"
        driver.page_source = "Access was denied HTTP ERROR 403 Reload"
        driver.find_elements.return_value = []
        wait = mock.Mock()
        wait.until.side_effect = lambda predicate: predicate(driver)
        with (
            mock.patch.object(self.authz, "login") as login,
            mock.patch.object(self.authz, "WebDriverWait", return_value=wait),
            mock.patch.object(self.authz, "COCKPIT_ROUTE_RETRY_ATTEMPTS", 2),
            mock.patch.object(self.authz, "reset_browser_session") as reset_session,
            mock.patch.object(self.authz.time, "sleep"),
            mock.patch.object(self.authz, "browser_diagnostics", return_value={"body": "HTTP ERROR 403"}),
        ):
            with self.assertRaisesRegex(RuntimeError, "Cockpit route did not become ready"):
                self.authz.cockpit_login(driver, "https://nas-test.local", "nasadmin", "secret")
        self.assertEqual(login.call_count, 2)
        reset_session.assert_called_once_with(driver, "https://nas-test.local")
        self.assertEqual(driver.get.call_count, 4)

    def test_secret_reader_rejects_symlink_and_permissive_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            secure = self.secret(root, "secure", "secret")
            link = root / "link"
            link.symlink_to(secure)
            with self.assertRaises((OSError, ValueError)):
                self.authz.read_secret(str(link))
            secure.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "group/world accessible"):
                self.authz.read_secret(str(secure))

    def test_native_share_route_rejects_authentik_redirect(self) -> None:
        with mock.patch.object(
            self.authz,
            "native_share_response",
            return_value={"status": 302, "url": "https://nas-test.local/identity/if/flow/login/"},
        ):
            with self.assertRaisesRegex(RuntimeError, "intercepted by Authentik"):
                self.authz.verify_native_share_route(object(), "https://nas-test.local")

    def test_hostile_identity_check_reads_exact_name_from_current_user_api(self) -> None:
        driver = mock.Mock()
        driver.execute_script.return_value = {
            "injectedImage": False,
            "executionMarker": None,
        }
        identity = {
            "status": 200,
            "body": '{"user":{"name":"<img src=x onerror=document.body.dataset.nasXss=1>"}}',
        }
        with mock.patch.object(
            self.authz,
            "fetch_request",
            return_value=identity,
        ) as request:
            self.authz.verify_no_identity_markup_injection(driver, "alice", require_hostile_display_name=True)
        request.assert_called_once_with(driver, "/identity/api/v3/core/users/me/", "GET")

    def test_hostile_identity_check_rejects_wrong_current_user_name(self) -> None:
        driver = mock.Mock()
        driver.execute_script.return_value = {
            "injectedImage": False,
            "executionMarker": None,
        }
        with mock.patch.object(
            self.authz,
            "fetch_request",
            return_value={"status": 200, "body": '{"user":{"name":"Alice Example"}}'},
        ):
            with self.assertRaisesRegex(RuntimeError, "did not contain the hostile display name"):
                self.authz.verify_no_identity_markup_injection(driver, "alice", require_hostile_display_name=True)

    def test_hostile_identity_check_rejects_dom_injection_signals(self) -> None:
        for result in (
            {"injectedImage": True, "executionMarker": None},
            {"injectedImage": False, "executionMarker": "1"},
        ):
            with self.subTest(result=result):
                driver = mock.Mock()
                driver.execute_script.return_value = result
                with self.assertRaisesRegex(RuntimeError, "executed identity-derived HTML"):
                    self.authz.verify_no_identity_markup_injection(driver, "alice")

    def test_hostile_identity_check_scans_open_shadow_roots_and_same_origin_frames(self) -> None:
        driver = mock.Mock()
        driver.execute_script.return_value = {
            "injectedImage": False,
            "executionMarker": None,
        }
        self.authz.verify_no_identity_markup_injection(driver, "alice")
        script = driver.execute_script.call_args.args[0]
        self.assertIn("element.shadowRoot", script)
        self.assertIn("element.contentDocument", script)

    def test_rendering_quality_rejects_visible_document_overflow(self) -> None:
        driver = mock.Mock()
        driver.execute_script.return_value = {
            "viewport": 305,
            "documentWidth": 325,
            "bodyWidth": 325,
            "overflow": [],
            "visibleOverflow": [{"tag": "DIV", "left": 300, "right": 325}],
            "duplicates": [],
        }
        driver.get_log.return_value = []
        with mock.patch.object(self.authz, "WebDriverWait"):
            with self.assertRaisesRegex(RuntimeError, "horizontal-overflow"):
                self.authz.verify_rendering_quality(driver, "Authentik portal")

    def test_login_fails_closed_after_persistent_authentik_flow_502(self) -> None:
        driver = mock.Mock()
        diagnostics = {
            "url": "https://nas-test.local/identity/if/flow/default-authentication-flow/",
            "body": "Response returned an error code",
            "console": [
                {
                    "message": (
                        "Failed to load resource: the server responded with a status of 502 "
                        "/identity/api/v3/flows/executor/default-authentication-flow/"
                    ),
                }
            ],
        }
        with (
            mock.patch.object(self.authz, "_login_once", side_effect=self.authz.TimeoutException()) as login_once,
            mock.patch.object(self.authz, "browser_diagnostics", return_value=diagnostics),
            mock.patch.object(self.authz, "reset_browser_session") as reset_session,
            mock.patch.object(self.authz.time, "sleep") as sleep,
        ):
            with self.assertRaisesRegex(RuntimeError, "Authentik browser login did not complete"):
                self.authz.login(driver, "https://nas-test.local", "post-b", "secret")

        self.assertEqual(login_once.call_count, 2)
        reset_session.assert_called_once_with(driver, "https://nas-test.local")
        sleep.assert_called_once_with(1)

    def test_allowed_route_rejects_unexpected_authentik_redirect(self) -> None:
        with mock.patch.object(
            self.authz,
            "fetch_status",
            return_value={"status": 200, "url": "https://nas-test.local/identity/if/flow/login/"},
        ):
            with self.assertRaisesRegex(RuntimeError, "expectedAllowed"):
                self.authz.verify_routes(object(), [self.authz.RouteExpectation("/shares/", True)])

    def test_allowed_route_rejects_launcher_fallback(self) -> None:
        with mock.patch.object(
            self.authz,
            "fetch_status",
            return_value={"status": 200, "url": "https://nas-test.local/identity/if/user/"},
        ):
            with self.assertRaisesRegex(RuntimeError, "expectedAllowed"):
                self.authz.verify_routes(object(), [self.authz.RouteExpectation("/shares/", True)])

    def test_denied_route_rejects_new_authentication_flow(self) -> None:
        with mock.patch.object(
            self.authz,
            "fetch_status",
            return_value={"status": 200, "url": "https://nas-test.local/identity/if/flow/login/"},
        ):
            with self.assertRaisesRegex(RuntimeError, "expectedAllowed"):
                self.authz.verify_routes(object(), [self.authz.RouteExpectation("/cockpit/", False)])

    def test_cross_user_personal_file_read_write_and_delete_are_all_denied(self) -> None:
        denied = {"status": 403, "url": "https://nas-test.local/shares/users/bob/isolation-e2e.txt", "body": ""}
        with mock.patch.object(self.authz, "authenticated_https_request", return_value=denied) as request:
            self.authz.verify_cross_user_file_access_blocked(object(), "https://nas-test.local", "bob")
        self.assertEqual([call.args[3] for call in request.call_args_list], ["GET", "PUT", "DELETE"])
        self.assertTrue(all(call.args[2] == "/shares/users/bob/isolation-e2e.txt" for call in request.call_args_list))

    def test_cross_user_personal_file_probe_fails_on_any_successful_operation(self) -> None:
        with mock.patch.object(
            self.authz,
            "authenticated_https_request",
            side_effect=[
                {"status": 404, "url": "https://nas-test.local/shares/users/bob/isolation-e2e.txt", "body": ""},
                {"status": 201, "url": "https://nas-test.local/shares/users/bob/isolation-e2e.txt", "body": ""},
            ],
        ):
            with self.assertRaisesRegex(RuntimeError, "cross-user PUT unexpectedly succeeded"):
                self.authz.verify_cross_user_file_access_blocked(object(), "https://nas-test.local", "bob")

    def test_administrator_sees_disjoint_syncthing_folders_for_each_user(self) -> None:
        folders = [
            {
                "id": "nas-post-a-backup",
                "path": "/tank/shares/users/post-a/syncthing",
                "devices": [{"deviceID": "local-device"}, {"deviceID": "device-a"}],
            },
            {
                "id": "nas-post-b-backup",
                "path": "/tank/shares/users/post-b/syncthing",
                "devices": [{"deviceID": "local-device"}, {"deviceID": "device-b"}],
            },
        ]
        driver = object()
        with mock.patch.object(
            self.authz,
            "fetch_syncthing_request",
            side_effect=[
                {
                    "status": 200,
                    "url": "https://nas-test.local/syncthing/",
                    "body": self.authz.json.dumps({"myID": "local-device"}),
                },
                {
                    "status": 200,
                    "url": "https://nas-test.local/syncthing/",
                    "body": self.authz.json.dumps(folders),
                },
            ],
        ) as request:
            self.authz.verify_administrator_syncthing_folders(driver, ["post-a", "post-b"])
        self.assertEqual(
            request.call_args_list,
            [
                mock.call(driver, "/syncthing/rest/system/status"),
                mock.call(driver, "/syncthing/rest/config/folders"),
            ],
        )

    def test_syncthing_browser_request_requires_ui_csrf_cookie(self) -> None:
        driver = mock.Mock()
        driver.current_url = "https://nas-test.local:8443/identity/if/user/"
        driver.get_cookies.return_value = [{"name": "authentik_session", "value": "session-value", "path": "/"}]

        with self.assertRaisesRegex(RuntimeError, "Syncthing CSRF cookie is unavailable"):
            self.authz.fetch_syncthing_request(driver, "/syncthing/rest/config/folders")

        driver.execute_async_script.assert_not_called()

    def test_administrator_syncthing_probe_rejects_shared_user_device(self) -> None:
        folders = [
            {
                "id": f"nas-{username}-backup",
                "path": f"/tank/shares/users/{username}/syncthing",
                "devices": [{"deviceID": "local-device"}, {"deviceID": "shared-device"}],
            }
            for username in ("post-a", "post-b")
        ]
        with mock.patch.object(
            self.authz,
            "fetch_syncthing_request",
            side_effect=[
                {
                    "status": 200,
                    "url": "https://nas-test.local/syncthing/",
                    "body": self.authz.json.dumps({"myID": "local-device"}),
                },
                {
                    "status": 200,
                    "url": "https://nas-test.local/syncthing/",
                    "body": self.authz.json.dumps(folders),
                },
            ],
        ):
            with self.assertRaisesRegex(RuntimeError, "share a user device"):
                self.authz.verify_administrator_syncthing_folders(object(), ["post-a", "post-b"])

    def test_administrator_syncthing_probe_requires_local_device(self) -> None:
        folders = [
            {
                "id": f"nas-{username}-backup",
                "path": f"/tank/shares/users/{username}/syncthing",
                "devices": [{"deviceID": f"device-{username}"}],
            }
            for username in ("post-a", "post-b")
        ]
        with mock.patch.object(
            self.authz,
            "fetch_syncthing_request",
            side_effect=[
                {
                    "status": 200,
                    "url": "https://nas-test.local/syncthing/",
                    "body": self.authz.json.dumps({"myID": "local-device"}),
                },
                {
                    "status": 200,
                    "url": "https://nas-test.local/syncthing/",
                    "body": self.authz.json.dumps(folders),
                },
            ],
        ):
            with self.assertRaisesRegex(RuntimeError, "does not include the local device"):
                self.authz.verify_administrator_syncthing_folders(object(), ["post-a", "post-b"])

    def test_copy_party_isolation_denies_peers_and_allows_administrator(self) -> None:
        def success(status: int = 200, body: str = "") -> dict[str, object]:
            return {"status": status, "url": "https://nas-test.local/shares/", "body": body}

        browser_responses = [
            success(201),
            success(201),
            success(body="copy-party-isolation-post-a"),
            success(204),
            success(body="copy-party-isolation-post-b"),
            success(204),
            success(body="copy-party-administrator-update-post-a"),
            success(204),
            success(body="copy-party-administrator-update-post-b"),
            success(204),
        ]
        driver = mock.MagicMock()
        with (
            mock.patch.object(self.authz, "browser", return_value=driver),
            mock.patch.object(self.authz, "login") as login,
            mock.patch.object(self.authz, "verify_routes") as verify_routes,
            mock.patch.object(self.authz, "fetch_request", side_effect=browser_responses) as request,
            mock.patch.object(self.authz, "authenticated_https_request", return_value=success(403)) as peer_request,
        ):
            self.authz.verify_copy_party_user_isolation(
                "https://nas-test.local",
                ("nasadmin", "admin-secret"),
                [("post-a", "a-secret"), ("post-b", "b-secret")],
            )

        self.assertEqual(login.call_count, 7)
        self.assertEqual(driver.quit.call_count, 7)
        self.assertEqual(verify_routes.call_count, 5)
        self.assertEqual(
            [(call.args[1][0].path, call.args[1][0].allowed) for call in verify_routes.call_args_list],
            [
                ("/shares/", True),
                ("/shares/", True),
                ("/shares/", True),
                ("/shares/", True),
                ("/syncthing/", True),
            ],
        )
        self.assertEqual(peer_request.call_count, 6)
        admin_paths = [call.args[1] for call in request.call_args_list[2:6]]
        self.assertEqual(
            admin_paths,
            [
                "/shares/users/post-a/isolation-e2e.txt",
                "/shares/users/post-a/isolation-e2e.txt",
                "/shares/users/post-b/isolation-e2e.txt",
                "/shares/users/post-b/isolation-e2e.txt",
            ],
        )
        self.assertEqual(
            [call.kwargs.get("replace", False) for call in request.call_args_list],
            [False, False, False, True, False, True, False, False, False, False],
        )

    def test_copy_party_isolation_logs_login_before_blocking_and_preserves_failure(self) -> None:
        driver = mock.MagicMock()
        output = StringIO()
        error = RuntimeError("isolation login failed")
        with (
            mock.patch.object(self.authz, "browser", return_value=driver),
            mock.patch.object(self.authz, "login", side_effect=error),
            mock.patch.object(self.authz, "browser_diagnostics", return_value={"url": "https://nas-test.local/"}),
            redirect_stderr(output),
        ):
            with self.assertRaises(RuntimeError) as raised:
                self.authz.verify_copy_party_user_isolation(
                    "https://nas-test.local", ("nasadmin", "admin-secret"), [("post-a", "a-secret")]
                )
        self.assertIs(raised.exception, error)
        self.assertIn("VM-BROWSER-STAGE-START: Isolation sentinel login (post-a)", output.getvalue())
        self.assertIn("VM-BROWSER-STAGE-FAIL: Isolation sentinel login (post-a)", output.getvalue())
        self.assertNotIn("a-secret", output.getvalue())
        self.assertNotIn("admin-secret", output.getvalue())
        driver.quit.assert_called_once_with()

    def test_allowed_route_rejects_service_unavailable(self) -> None:
        with (
            mock.patch.object(
                self.authz,
                "fetch_status",
                return_value={"status": 503, "url": "https://nas-test.local/metrics/"},
            ),
            mock.patch.object(self.authz.time, "sleep"),
        ):
            with self.assertRaisesRegex(RuntimeError, '"status": 503'):
                self.authz.verify_routes(object(), [self.authz.RouteExpectation("/metrics/", True)])

    def test_capability_routes_cover_every_user_capability(self) -> None:
        self.assertEqual(
            self.authz.capability_routes(),
            {
                "files": "/shares/",
                "webdav": "/shares/dav/",
                "vault": "/vault/",
                "syncthing": "/settings/syncthing",
            },
        )


if __name__ == "__main__":
    unittest.main()
