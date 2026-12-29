#!/usr/bin/env python3
"""Add a repository, choose it in the ready job, and add a job on Hangar's page.

tests/vm/hangar.sh page then checks what the page left on the system.
"""

from __future__ import annotations

import argparse
import secrets
from collections.abc import Callable

from authz import browser, browser_step, close_browser, cockpit_login, read_secret
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.remote.webelement import WebElement
from selenium.webdriver.support.ui import Select, WebDriverWait

REPOSITORY = "browser"
REPOSITORY_PATH = "/tank/vm-hangar/browser"


class Page:
    def __init__(self, driver: webdriver.Chrome) -> None:
        self.driver = driver
        self.wait = WebDriverWait(driver, 90)

    def visible(self, selector: str, text: str = "") -> WebElement:
        """Return the first visible element whose text is text, after any animation."""

        def find(driver: webdriver.Chrome) -> WebElement | bool:
            for element in driver.find_elements(By.CSS_SELECTOR, selector):
                if element.is_displayed() and (not text or element.text.strip() == text):
                    return element
            return False

        return self.wait.until(find, f"{selector} {text!r}")

    def click(self, selector: str, text: str = "") -> None:
        def attempt(_driver: webdriver.Chrome) -> bool:
            element = self.visible(selector, text)
            if not element.is_enabled():
                return False
            element.click()
            return True

        WebDriverWait(self.driver, 90, ignored_exceptions=[Exception]).until(attempt, f"click {selector} {text!r}")

    def fill(self, selector: str, value: str) -> None:
        # A dialog that is still opening takes the focus, and the keys are lost.
        def attempt(_driver: webdriver.Chrome) -> bool:
            element = self.visible(selector)
            element.clear()
            element.send_keys(value)
            return element.get_attribute("value") == value

        self.wait.until(attempt, f"{selector} does not take its text")

    def gone(self, selector: str) -> None:
        self.wait.until(
            lambda driver: not any(e.is_displayed() for e in driver.find_elements(By.CSS_SELECTOR, selector)),
            f"{selector} stays open",
        )

    def shows(self, text: str) -> None:
        self.wait.until(lambda driver: text in driver.find_element(By.TAG_NAME, "body").text, f"no text {text!r}")

    def tab(self, name: str) -> None:
        self.click(".nav-pills .nav-link", name)


def open_page(page: Page, url: str) -> None:
    page.driver.get(url)
    page.visible(".nav-pills .nav-link", "Repositories")
    text = page.driver.find_element(By.TAG_NAME, "body").text
    for feature in ("Recovery", "Install", "Update to"):
        if feature in text:
            raise RuntimeError(f"the page offers {feature!r}, which this appliance does not support")


def add_repository(page: Page) -> None:
    page.tab("Repositories")
    page.click("button", "Add repository")
    page.fill("#hangar-repo-id", REPOSITORY)
    page.fill("#hangar-repo-f-path", REPOSITORY_PATH)
    page.click("#hangar-repo-edit button[type=submit]")
    password = secrets.token_urlsafe(24)
    page.fill("#hangar-password-input", password)
    page.fill("#hangar-password-confirm", password)
    page.click("#hangar-password button[type=submit]")
    page.shows(f"Repository {REPOSITORY} is ready.")


def save_job(page: Page, job: str) -> None:
    Select(page.visible("#hangar-job-repo")).select_by_value(REPOSITORY)
    enabled = page.driver.find_element(By.ID, "hangar-job-enabled")
    if not enabled.is_selected():
        enabled.click()
    page.click("#hangar-job-edit button[type=submit]")
    page.gone("#hangar-job-edit")
    # The list is read again only after the timer runs.
    page.visible(f'[aria-label="Disable job {job}"]')


def choose_repository(page: Page) -> None:
    page.tab("Jobs")
    page.click("#hangar-jobs button", "Edit")
    save_job(page, "nas")


def add_job(page: Page) -> None:
    page.tab("Jobs")
    page.click("button", "Create job")
    page.fill("#hangar-job-id", "browser")
    page.fill("#hangar-job-paths", "/etc/machine-id")
    save_job(page, "browser")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--origin", help="address of the appliance; signs in through Authentik")
    parser.add_argument("--administrator-password-file")
    parser.add_argument("--page", help="address of the page in a Cockpit session without a sign-in")
    args = parser.parse_args()
    driver = browser()
    try:
        url = args.page
        if url is None:
            password = read_secret(args.administrator_password_file)
            browser_step(driver, "Cockpit login", lambda: cockpit_login(driver, args.origin, "nasadmin", password))
            url = args.origin.rstrip("/") + "/cockpit/cockpit/@localhost/hangar/index.html"
        page = Page(driver)
        steps: list[tuple[str, Callable[[], None]]] = [
            ("Hangar page", lambda: open_page(page, url)),
            ("Hangar repository", lambda: add_repository(page)),
            ("Hangar ready job", lambda: choose_repository(page)),
            ("Hangar new job", lambda: add_job(page)),
        ]
        for label, step in steps:
            browser_step(driver, label, step)
    finally:
        close_browser(driver)
    print("Hangar's page added a repository and a job")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
