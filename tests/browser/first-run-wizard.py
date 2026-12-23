#!/usr/bin/env python3
"""Complete appliance first start through the GUI bootstrap system.

Drives the standalone First start wizard (behind the Authentik gate) exactly as an
operator would: sign in with the documented bootstrap identity, review the
prepared plan, submit the KeePassXC password plus administrator details, and
wait for the submitted first-start job to finish. The resulting job document
is written to --result-file so the VM fixture can assert the full report.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from selenium import webdriver
from selenium.common.exceptions import NoSuchElementException, WebDriverException
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

from authz import browser, browser_diagnostics, first, login, read_secret, search_roots


def open_setup_page(driver: webdriver.Chrome, origin: str) -> WebDriverWait:
    driver.get(origin.rstrip("/") + "/setup/")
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
        container = wait.until(lambda current: first(current, ["#wizard-data-disks"]))
        selected = []
        for checkbox in container.find_elements(By.CSS_SELECTOR, 'input[type="checkbox"]'):
            label = driver.find_element(By.CSS_SELECTOR, f'label[for="{checkbox.get_attribute("id")}"]')
            path = label.text.split()[0]
            if path in args.device:
                if not checkbox.is_enabled():
                    raise RuntimeError(f"Requested data disk is unavailable: {path}")
                checkbox.click()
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

    try:
        destructive = first(driver, ["#wizard-destructive"])
    except NoSuchElementException:
        destructive = None
    if destructive is not None and not destructive.is_selected():
        destructive.click()
    click_button("Next")
    click_button("Run setup")


def read_job_document(driver: webdriver.Chrome) -> dict[str, Any]:
    """Read the completed job document rendered by the wizard page.

    The page polls with its own in-memory capability, so this probe never
    handles job identifiers or capabilities itself.
    """
    try:
        element = driver.find_element(By.CSS_SELECTOR, "#wizard-job-document")
        text = element.get_attribute("textContent") or ""
    except WebDriverException:
        return {}
    try:
        value = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return {}
    return value if isinstance(value, dict) else {}


def wait_for_job(driver: webdriver.Chrome, timeout_seconds: int) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    last_job: dict[str, Any] = {}
    while time.monotonic() < deadline:
        danger_alerts = driver.find_elements(By.CSS_SELECTOR, ".pf-v6-c-alert.pf-m-danger")
        errors = [alert.text.strip() for alert in danger_alerts if alert.is_displayed() and alert.text.strip()]
        if errors:
            raise RuntimeError(f"first-start submission failed: {' | '.join(errors)}")
        last_job = read_job_document(driver)
        if last_job.get("status") in {"complete", "complete-unverified", "failed"}:
            return last_job
        time.sleep(2)
    details = json.dumps(browser_diagnostics(driver), indent=2, sort_keys=True)
    raise RuntimeError(
        f"first-start job did not finish within {timeout_seconds}s; last output: "
        f"{json.dumps(last_job)[-2000:]}\n{details}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="Public NAS origin, e.g. https://nas-test.local:8443")
    parser.add_argument("--bootstrap-password-file", required=True, help="File with the Authentik bootstrap password")
    parser.add_argument("--keepass-password-file", required=True, help="File with the KeePassXC database password")
    parser.add_argument("--admin-username", required=True)
    parser.add_argument("--admin-name", required=True)
    parser.add_argument("--admin-email", required=True)
    parser.add_argument("--admin-password-file", required=True, help="File with the administrator password")
    parser.add_argument("--device", action="append", default=[], help="Storage device to confirm; repeatable")
    parser.add_argument(
        "--create-plan", action="store_true", help="Require discovery and creation of a fresh plan through the GUI"
    )
    parser.add_argument("--encrypt-storage", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--job-timeout-seconds", type=int, default=1200)
    parser.add_argument("--result-file", help="Write the final job document JSON here")
    args = parser.parse_args()

    bootstrap_password = read_secret(args.bootstrap_password_file)
    keepass_password = read_secret(args.keepass_password_file)
    admin_password = read_secret(args.admin_password_file)

    driver = browser()
    try:
        login(driver, args.origin, "akadmin", bootstrap_password)
        wait = open_setup_page(driver, args.origin)
        fill_wizard(driver, wait, args, keepass_password, admin_password)
        job = wait_for_job(driver, args.job_timeout_seconds)
    except Exception:
        try:
            print(json.dumps(browser_diagnostics(driver), indent=2, sort_keys=True), file=sys.stderr)
        finally:
            driver.quit()
        raise
    finally:
        try:
            driver.quit()
        except WebDriverException:
            pass

    if job.get("status") != "complete":
        raise RuntimeError(f"first-start job failed: {json.dumps(job, indent=2, sort_keys=True)}")
    if args.result_file:
        with open(args.result_file, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(job, indent=2, sort_keys=True) + "\n")
    print("first-run wizard job completed:", job.get("jobId"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
