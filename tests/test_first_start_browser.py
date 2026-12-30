"""The wait of the VM browser test for the end of first start."""

from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests/browser/first-start-wizard.py"
CONFIRM_STEP = ROOT / "setup/first-start-wizard/src/steps/ConfirmStep.jsx"


def load_script() -> types.ModuleType:
    """Import the script without Selenium, which only the VM has."""
    stubs: dict[str, object] = {
        name: mock.MagicMock()
        for name in (
            "authz",
            "selenium",
            "selenium.common",
            "selenium.webdriver",
            "selenium.webdriver.common",
            "selenium.webdriver.common.by",
            "selenium.webdriver.support",
            "selenium.webdriver.support.ui",
        )
    }
    exceptions = types.ModuleType("selenium.common.exceptions")
    exceptions.__dict__["StaleElementReferenceException"] = type("Stale", (Exception,), {})
    stubs["selenium.common.exceptions"] = exceptions
    spec = importlib.util.spec_from_file_location("first_start_wizard", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, stubs):
        spec.loader.exec_module(module)
    return module


class Alert:
    def __init__(self, variant: str, text: str, element_id: str | None = None) -> None:
        self.attributes = {"class": f"pf-v6-c-alert pf-m-{variant}", "id": element_id}
        self.text = text

    def get_attribute(self, name: str) -> str | None:
        return self.attributes[name]

    def is_displayed(self) -> bool:
        return True


class Page:
    """Shows the next list of alerts on each look."""

    def __init__(self, *looks: list[Alert]) -> None:
        self.looks = list(looks)

    def find_elements(self, _by: object, _selector: str) -> list[Alert]:
        return self.looks.pop(0)


class WaitForCompletionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.script = load_script()
        self.warning = Alert("danger", "The listed devices will be wiped", self.script.WIPE_WARNING_ID)

    def wait(self, page: Page) -> None:
        with mock.patch.object(self.script.time, "sleep"):
            self.script.wait_for_completion(page, 60)

    def test_the_wipe_warning_that_outlives_the_click_is_no_failure(self) -> None:
        page = Page([self.warning], [Alert("info", "Setup is in progress")], [Alert("success", "Setup completed")])
        self.wait(page)
        self.assertEqual(page.looks, [])

    def test_a_failure_next_to_the_warning_is_reported(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "Setup failed") as raised:
            self.wait(Page([self.warning, Alert("danger", "Setup failed")]))
        self.assertNotIn("wiped", str(raised.exception))

    def test_the_wizard_gives_its_warning_the_ignored_id(self) -> None:
        self.assertIn(f'id="{self.script.WIPE_WARNING_ID}"', CONFIRM_STEP.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
