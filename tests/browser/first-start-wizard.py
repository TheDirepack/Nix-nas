#!/usr/bin/env python3
"""Complete appliance first start through the GUI.

Drives the first-start wizard exactly as an operator would: enter the code that the
console shows, review the prepared plan, submit the KeePassXC password plus administrator details, and
wait until the page reports the completed setup.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from selenium import webdriver
from selenium.common.exceptions import StaleElementReferenceException
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select, WebDriverWait

from authz import browser, browser_diagnostics, close_browser, first, read_secret, search_roots

# The review warns about the wipe in red. The warning can still be on the page
# right after "Run setup", and it is not a failure.
WIPE_WARNING_ID = "wizard-wipe-warning"


def open_setup_page(driver: webdriver.Chrome, origin: str, code: str) -> WebDriverWait:
    # Selenium cannot fill in the password prompt of the browser. The browser keeps the
    # code of the first address, and a page whose address holds one cannot use fetch.
    scheme, host = origin.rstrip("/").split("://", 1)
    driver.get(f"{scheme}://setup:{code}@{host}/setup/")
    driver.get(f"{scheme}://{host}/setup/")
    wait = WebDriverWait(driver, 60)
    wait.until(lambda current: first(current, ["#wizard-admin-username"]))
    return wait


def fill_wizard(
    driver: webdriver.Chrome,
    wait: WebDriverWait,
    args: argparse.Namespace,
    keepass_password: str,
    admin_password: str,
) -> None:
    def send(selector: str, value: str) -> None:
        element = wait.until(lambda current: first(current, [selector]))
        element.clear()
        element.send_keys(value)

    def click_button(label: str) -> None:
        button = wait.until(
            lambda current: next(
                (
                    element
                    for root in search_roots(current)
                    for element in root.find_elements(By.CSS_SELECTOR, "button")
                    if element.is_displayed() and element.is_enabled() and element.text.strip() == label
                ),
                None,
            )
        )
        button.click()

    send("#wizard-admin-username", args.admin_username)
    send("#wizard-admin-name", args.admin_name)
    send("#wizard-admin-email", args.admin_email)
    send("#wizard-admin-password", admin_password)
    send("#wizard-admin-password-confirm", admin_password)

    send("#wizard-keepass-password", keepass_password)
    send("#wizard-keepass-password-confirm", keepass_password)
    click_button("Next")

    if args.create_plan:
        wait.until(lambda current: first(current, ["#wizard-presets"]))
        click_button("Advanced")
        if args.storage_backend:
            backend = wait.until(lambda current: first(current, ["#wizard-pool-backend"]))
            Select(backend).select_by_value(args.storage_backend)
        container = wait.until(lambda current: first(current, ["#wizard-data-disks"]))
        selected = []
        for checkbox in container.find_elements(By.CSS_SELECTOR, 'input[type="checkbox"]'):
            label = driver.find_element(By.CSS_SELECTOR, f'label[for="{checkbox.get_attribute("id")}"]')
            path = label.text.split()[0]
            requested = path in args.device
            if requested and not checkbox.is_enabled():
                raise RuntimeError(f"Requested data disk is unavailable: {path}")
            # The recommended proposal is already selected.
            if checkbox.is_selected() != requested:
                checkbox.click()
            if requested:
                selected.append(path)
        if sorted(selected) != sorted(args.device):
            raise RuntimeError("The browser did not discover every requested data disk")
        click_button("Review storage plan")

    devices = wait.until(lambda current: first(current, ["#wizard-plan-devices"]))
    for device in args.device:
        if device not in devices.text:
            raise RuntimeError(f"first-start storage plan does not contain {device}: {devices.text}")

    encryption = wait.until(lambda current: first(current, ["#wizard-encrypt-storage"]))
    if encryption.is_selected() != args.encrypt_storage:
        encryption.click()

    if args.device:
        destructive = wait.until(lambda current: first(current, ["#wizard-destructive"]))
        if not destructive.is_selected():
            destructive.click()
    click_button("Next")
    click_button("Run setup")


def wait_for_completion(driver: webdriver.Chrome, timeout_seconds: int) -> None:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        alerts = driver.find_elements(By.CSS_SELECTOR, ".pf-v6-c-alert")
        try:
            shown = [
                (alert.get_attribute("class") or "", alert.text.strip())
                for alert in alerts
                if alert.is_displayed() and alert.text.strip() and alert.get_attribute("id") != WIPE_WARNING_ID
            ]
        except StaleElementReferenceException:
            continue  # the page rendered again
        errors = [text for classes, text in shown if "pf-m-danger" in classes]
        if errors:
            raise RuntimeError(f"first-start setup failed: {' | '.join(errors)}")
        if any("Setup completed" in text for _classes, text in shown):
            return
        time.sleep(2)
    details = json.dumps(browser_diagnostics(driver), indent=2, sort_keys=True)
    raise RuntimeError(f"first-start job did not finish within {timeout_seconds}s\n{details}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="Public NAS origin, e.g. https://nas-test.local:8443")
    parser.add_argument("--setup-code-file", required=True, help="File with the setup code that the console shows")
    parser.add_argument("--keepass-password-file", required=True, help="File with the KeePassXC database password")
    parser.add_argument("--admin-username", required=True)
    parser.add_argument("--admin-name", required=True)
    parser.add_argument("--admin-email", required=True)
    parser.add_argument("--admin-password-file", required=True, help="File with the administrator password")
    parser.add_argument("--device", action="append", default=[], help="Storage device to confirm; repeatable")
    parser.add_argument("--storage-backend", choices=("zfs", "btrfs"), help="Storage backend for a fresh plan")
    parser.add_argument(
        "--create-plan", action="store_true", help="Require discovery and creation of a fresh plan through the GUI"
    )
    parser.add_argument("--encrypt-storage", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--job-timeout-seconds", type=int, default=1200)
    args = parser.parse_args()

    setup_code = read_secret(args.setup_code_file)
    keepass_password = read_secret(args.keepass_password_file)
    admin_password = read_secret(args.admin_password_file)

    driver = browser()
    try:
        wait = open_setup_page(driver, args.origin, setup_code)
        fill_wizard(driver, wait, args, keepass_password, admin_password)
        wait_for_completion(driver, args.job_timeout_seconds)
    except Exception:
        print(json.dumps(browser_diagnostics(driver), indent=2, sort_keys=True), file=sys.stderr)
        raise
    finally:
        close_browser(driver)

    print("first-start wizard setup completed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
