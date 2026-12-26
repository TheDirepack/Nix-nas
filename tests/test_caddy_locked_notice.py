"""Locked-boot browser surface: Caddy selection, the gated unlock page, and the fallback notice."""

from __future__ import annotations

import html.parser
import json
import pathlib
import re
import subprocess
import tempfile
import unittest

from tests.caddy_site import CADDY_SELECT_NIX, nix_string
from tests.go_binaries import binary

ROOT = pathlib.Path(__file__).resolve().parents[1]
NOTICE = ROOT / "web/locked/index.html"
UNLOCK_PAGE = ROOT / "web/unlock/index.html"
UNLOCK_SCRIPT = ROOT / "web/unlock/unlock.js"


class SelectorHarness:
    """Run the shipped selector with fake systemctl/caddy and temporary state paths."""

    def __init__(self, root: pathlib.Path, *, reload_status: int = 0, reconcile_status: int = 1) -> None:
        self.root = root
        self.log = root / "calls.log"
        self.active = root / "caddy-active.conf"
        self.state = root / "state.json"
        self.secrets = root / "secrets"
        self.secrets.mkdir()
        bin_dir = root / "bin"
        bin_dir.mkdir()
        (bin_dir / "systemctl").write_text(
            "#!/bin/sh\n"
            f'echo "systemctl $*" >> "{self.log}"\n'
            'case "$1" in\n'
            "  is-active) exit 0 ;;\n"
            f"  start) exit {reconcile_status} ;;\n"
            "  *) exit 0 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        (bin_dir / "caddy").write_text(
            "#!/bin/sh\n"
            f'echo "caddy $* active=$(cat "{self.active}")" >> "{self.log}"\n'
            f'if [ "$1" = reload ]; then exit {reload_status}; fi\n'
            "exit 0\n",
            encoding="utf-8",
        )
        # Validation runs as the Caddy user with owned scratch directories; the
        # fakes keep the directory layout without needing root.
        (bin_dir / "install").write_text(
            '#!/bin/sh\nset -e\nwhile [ $# -gt 0 ]; do case "$1" in -d) shift ;; -m|-o|-g) shift 2 ;; '
            '*) mkdir -p "$1"; shift ;; esac; done\n',
            encoding="utf-8",
        )
        (bin_dir / "runuser").write_text(
            '#!/bin/sh\nwhile [ "$1" != "--" ]; do shift; done\nshift\nexec "$@"\n', encoding="utf-8"
        )
        for tool in ("systemctl", "caddy", "install", "runuser"):
            (bin_dir / tool).chmod(0o755)
        substitutions = {
            "${activeCaddyPath}": str(self.active),
            "${managedPath}": str(root / "caddy-managed.conf"),
            "${planPath}": str(root / "plan.json"),
            "${desiredPath}": str(root / "services"),
            "${authorityLockPath}": str(root / ".services.lock"),
            "${historyRepoPath}": str(root / "history.git"),
            "${setupCaddyfile}": "SETUP",
            "${baseCaddyfile}": "BASE",
            "${lockedCaddyfile}": "LOCKED",
            "${nasInternal.nasV2}/bin/nas-v2": str(binary("nas-v2")),
            "${lib.escapeShellArg fullCaddyImport}": "'import FULL'",
            "${lib.escapeShellArg selectorLockPath}": str(root / "selector.lock"),
            "${secretRoot}": str(self.secrets),
            "${caddyPackage}/bin/": "",
            "${runOptions}": "--config active",
            "${config.services.caddy.user}": "caddy",
            "${config.services.caddy.group}": "caddy",
            "/var/lib/nas-setup/state.json": str(self.state),
        }
        script = nix_string(CADDY_SELECT_NIX.read_text(encoding="utf-8"), 'writeShellScript "nas-caddy-select"')
        script = re.sub(r"\$\{pkgs\.[a-z-]+\}/bin/", "", script)
        for nix, value in substitutions.items():
            script = script.replace(nix, value)
        if "${" in script:
            raise AssertionError(f"unsubstituted Nix interpolation: {script[script.index('${') :][:80]}")
        self.script = root / "select.sh"
        self.script.write_text(script, encoding="utf-8")
        self.path = f"{bin_dir}:/usr/bin:/bin"

    def run(self, *arguments: str, setup_complete: bool, unlocked: bool) -> subprocess.CompletedProcess[str]:
        self.state.unlink(missing_ok=True)
        (self.secrets / "ready").unlink(missing_ok=True)
        self.log.write_text("", encoding="utf-8")
        if setup_complete:
            self.state.write_text("{}", encoding="utf-8")
        if unlocked:
            (self.secrets / "ready").write_text("", encoding="utf-8")
        return subprocess.run(
            ["bash", str(self.script), *arguments],
            env={"PATH": self.path},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def publish_generated_revision(self) -> None:
        """Create the applied desired-state revision the selector requires for full routes."""
        desired = self.root / "services"
        desired.mkdir()
        for name in ("photos", "music"):
            (desired / f"{name}.yaml").write_text("schemaVersion: 3\n", encoding="utf-8")
        (self.root / "caddy-managed.conf").write_text("(nas_v2_managed_paths) {\n}\n", encoding="utf-8")
        history = [binary("nas-v2"), "history", "--authority", str(desired)]
        history += ["--repository", str(self.root / "history.git")]
        recorded = subprocess.run([*history, "record"], check=True, capture_output=True, text=True)
        revision = json.loads(recorded.stdout)["head"]
        subprocess.run([*history, "mark-applied"], check=True, capture_output=True)
        (self.root / "plan.json").write_text(json.dumps({"desiredRevision": revision}), encoding="utf-8")

    def calls(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines()


class LockedSelectionTests(unittest.TestCase):
    def harness(self, **kwargs: int) -> SelectorHarness:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return SelectorHarness(pathlib.Path(temporary.name), **kwargs)

    def test_completed_setup_without_secrets_loads_the_locked_configuration(self) -> None:
        harness = self.harness()
        completed = harness.run(setup_complete=True, unlocked=False)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(harness.active.read_text(encoding="utf-8"), "import LOCKED\n")
        calls = harness.calls()
        self.assertIn("caddy reload --config active --force active=import LOCKED", calls)
        self.assertFalse(any("SETUP" in call for call in calls), "setup routes must never load while locked")
        self.assertFalse(any("start" in call.split()[:2] for call in calls), "locked boot must not reconcile")

    def test_first_start_keeps_the_setup_routes(self) -> None:
        harness = self.harness()
        for unlocked in (False, True):
            with self.subTest(unlocked=unlocked):
                completed = harness.run(setup_complete=False, unlocked=unlocked)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(harness.active.read_text(encoding="utf-8"), "import SETUP\n")
                self.assertFalse(any("LOCKED" in call for call in harness.calls()))

    def test_unlocked_appliance_selects_the_full_configuration(self) -> None:
        harness = self.harness(reconcile_status=0)
        harness.publish_generated_revision()
        completed = harness.run("applications", setup_complete=True, unlocked=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(harness.active.read_text(encoding="utf-8"), "import FULL\n")
        calls = harness.calls()
        self.assertIn("systemctl start nas-managed-services-reconcile.service", calls)
        self.assertIn("caddy reload --config active --force active=import FULL", calls)
        self.assertFalse(any("LOCKED" in call for call in calls))

    def test_unlocked_appliance_without_a_current_revision_serves_the_base(self) -> None:
        harness = self.harness(reconcile_status=1)
        completed = harness.run("applications", setup_complete=True, unlocked=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(harness.active.read_text(encoding="utf-8"), "import BASE\n")
        self.assertFalse(any("LOCKED" in call for call in harness.calls()))

    def test_edited_authority_serves_the_base(self) -> None:
        harness = self.harness(reconcile_status=0)
        harness.publish_generated_revision()
        (harness.root / "services/photos.yaml").write_text("# unrecorded edit\nschemaVersion: 3\n", encoding="utf-8")
        completed = harness.run("applications", setup_complete=True, unlocked=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(harness.active.read_text(encoding="utf-8"), "import BASE\n")
        self.assertFalse(any("import FULL" in call for call in harness.calls()))

    def test_a_failed_reconcile_keeps_the_routes_in_use(self) -> None:
        harness = self.harness(reconcile_status=0)
        harness.publish_generated_revision()
        harness.run("applications", setup_complete=True, unlocked=True)
        (harness.root / "services/photos.yaml").write_text("# unrecorded edit\nschemaVersion: 3\n", encoding="utf-8")
        completed = harness.run("applications", setup_complete=True, unlocked=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("stay in use", completed.stderr)
        self.assertEqual(harness.active.read_text(encoding="utf-8"), "import FULL\n")
        self.assertFalse(any("reload" in call for call in harness.calls()))

    def test_only_the_run_after_caddy_waits_for_the_applications(self) -> None:
        harness = self.harness(reconcile_status=0)
        completed = harness.run(setup_complete=True, unlocked=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(harness.active.read_text(encoding="utf-8"), "import BASE\n")
        starts = [call for call in harness.calls() if call.startswith("systemctl start")]
        self.assertEqual(starts, ["systemctl start --no-block nas-caddy-select-applications.service"])

    def test_a_nas_locked_during_the_apply_keeps_the_locked_pages(self) -> None:
        harness = self.harness(reconcile_status=0)
        harness.publish_generated_revision()
        systemctl = harness.root / "bin/systemctl"
        systemctl.write_text(
            systemctl.read_text(encoding="utf-8").replace("start) ", f"start) rm -f '{harness.secrets}/ready'; "),
            encoding="utf-8",
        )
        harness.run("applications", setup_complete=True, unlocked=True)
        self.assertNotIn("FULL", harness.active.read_text(encoding="utf-8"))

    def test_caddy_does_not_wait_for_applications_that_can_need_it(self) -> None:
        harness = self.harness(reconcile_status=0)
        systemctl = harness.root / "bin/systemctl"
        systemctl.write_text(
            systemctl.read_text(encoding="utf-8").replace("is-active) exit 0", "is-active) exit 3"),
            encoding="utf-8",
        )
        for configuration in ("BASE", "FULL"):
            with self.subTest(configuration=configuration):
                completed = harness.run(setup_complete=True, unlocked=True)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(harness.active.read_text(encoding="utf-8"), f"import {configuration}\n")
                self.assertFalse(any("start" in call.split()[:2] for call in harness.calls()))
            if configuration == "BASE":
                harness.publish_generated_revision()
                harness.active.write_text("import FULL\n", encoding="utf-8")

    def test_failed_locked_reload_stops_caddy(self) -> None:
        harness = self.harness(reload_status=1)
        completed = harness.run(setup_complete=True, unlocked=False)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("systemctl stop --no-block caddy.service", harness.calls())


class NoticeParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str | None]] = []
        self.text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.attributes.extend(attrs)

    def handle_data(self, data: str) -> None:
        self.text.append(data)


class LockedNoticeContentTests(unittest.TestCase):
    def test_fallback_notice_is_static_guidance_without_management_actions(self) -> None:
        parser = NoticeParser()
        parser.feed(NOTICE.read_text(encoding="utf-8"))
        for tag in ("script", "form", "input", "button", "iframe", "a", "link", "img"):
            self.assertNotIn(tag, parser.tags, f"locked notice must not contain <{tag}>")
        self.assertFalse([name for name, _value in parser.attributes if name.startswith("on")])
        self.assertIn(("id", "nas-locked"), parser.attributes)
        text = " ".join(" ".join(parser.text).split())
        self.assertIn("sudo nas-secrets activate", text)
        self.assertIn("local recovery administrator", text)
        self.assertIn("SSH with a provisioned recovery key", text)

    def test_unlock_page_posts_only_the_password_to_its_own_api(self) -> None:
        parser = NoticeParser()
        parser.feed(UNLOCK_PAGE.read_text(encoding="utf-8"))
        self.assertFalse([name for name, _value in parser.attributes if name.startswith("on")])
        self.assertIn(("src", "unlock.js"), parser.attributes)
        self.assertIn(("type", "password"), parser.attributes)
        self.assertRegex(UNLOCK_PAGE.read_text(encoding="utf-8"), r'<form id="unlock-form" method="post"')
        self.assertRegex(
            UNLOCK_PAGE.read_text(encoding="utf-8"),
            r'<fieldset id="unlock-controls" disabled>\s*<label[^>]*>[^<]*</label>\s*'
            r'<input id="unlock-password" type="password"[^>]*>\s*'
            r'<button id="unlock-submit" type="submit">[^<]*</button>\s*</fieldset>',
        )
        self.assertNotIn(("name", "password"), parser.attributes)
        self.assertNotIn("style", parser.tags, "the unlock page CSP forbids inline styles")
        script = UNLOCK_SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'fetch\("([^"]+)"', script), ["/unlock/api/status", "/unlock/api/activate"])
        self.assertIn("body: new TextEncoder().encode(password)", script)
        self.assertIn('input.value = "";', script)
        self.assertLess(script.index('form.addEventListener("submit"'), script.index("controls.disabled = false;"))
        for forbidden in ("localStorage", "sessionStorage", "innerHTML", "eval(", "document.cookie"):
            self.assertNotIn(forbidden, script)


if __name__ == "__main__":
    unittest.main()
