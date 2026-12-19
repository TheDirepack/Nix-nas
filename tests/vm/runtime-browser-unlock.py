#!/usr/bin/env python3
"""Exercise runtime lock recovery through Authentik and the public unlock page."""

import pathlib
import importlib.util
import sys

sys.path.insert(0, "/var/lib/nas-test/repo/tests/browser")
from authz import browser, close_browser, login  # noqa: E402
from selenium.webdriver.common.by import By  # noqa: E402
from selenium.webdriver.support.ui import WebDriverWait  # noqa: E402


def main() -> None:
    spec = importlib.util.spec_from_file_location("setup_reboot_e2e", "/var/lib/nas-test/repo/tests/vm/setup-reboot-e2e.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("locked-surface checks are unavailable")
    checks = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checks)
    checks.verify_locked_browser_surface()
    administrator_password = pathlib.Path("/var/lib/nas-test/setup/nasadmin.password").read_text().rstrip("\n")
    keepass_password = sys.stdin.readline().rstrip("\n")
    driver = browser()
    try:
        login(driver, "https://nas-test.local:8443", "nasadmin", administrator_password, "/unlock/")
        wait = WebDriverWait(driver, 120)
        password = wait.until(lambda current: current.find_element(By.ID, "unlock-password"))
        password.send_keys(keepass_password)
        driver.find_element(By.ID, "unlock-submit").click()
        # Caddy may reload during activation, so the response can be interrupted.
        # The caller independently waits for the protected target and mounted key.
        wait.until(lambda current: current.find_element(By.ID, "unlock-status").text != "")
    finally:
        close_browser(driver)


if __name__ == "__main__":
    main()
