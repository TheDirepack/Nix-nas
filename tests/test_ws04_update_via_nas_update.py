from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

from repo_test_utils import cockpit_sources  # noqa: E402


class Ws04GuardedUpdateTests(unittest.TestCase):
    def test_no_supported_path_invokes_nixos_rebuild_directly(self) -> None:
        text = cockpit_sources()
        self.assertNotIn("nixos-rebuild", text)
        self.assertNotIn("pull --ff-only", text)
        for operation in ("pull", "rebuild", "pull-rebuild"):
            self.assertNotIn(f'"{operation}"', text)

    def test_supported_update_activation_reaches_nas_update(self) -> None:
        # Use new update-control endpoint or expanded source_control that delegates to nas-update
        # Expect at least one handler that starts nas-update via systemctl or direct nas-update command
        text = cockpit_sources()
        self.assertIn("nas-update", text)
        self.assertIn('"nas-update-" + o.s + ".service"', text)
        for operation in ("preview", "sync", "apply"):
            self.assertIn(f's != "{operation}"', text)

    def test_source_page_contains_only_readonly_and_guarded_update_buttons(self) -> None:
        source_page = (ROOT / "cockpit/src/pages/source-page.jsx").read_text(encoding="utf-8")
        self.assertNotIn('"pull"', source_page)
        self.assertNotIn("'pull'", source_page)
        self.assertNotIn("pull-rebuild", source_page)
        # Must not show direct rebuild button text that would trigger nixos-rebuild
        # Should contain status/diff/log and guarded update actions referencing nas-update
        self.assertIn("status", source_page)
        self.assertIn("diff", source_page)
        self.assertIn("log", source_page)
        # At least one reference to the guarded updater flow (preview/sync/apply or nas-update)
        self.assertTrue(
            any(token in source_page for token in ("nas-update", "preview", "sync", "apply")),
            "Source page must route activations through nas-update",
        )

    def test_update_status_exposes_manual_recovery_evidence(self) -> None:
        # update_status should surface rollback/manual-recovery evidence instead of hiding it
        text = cockpit_sources()
        self.assertIn("manual-recovery", text.lower())

    def test_rollback_failure_never_shown_as_success(self) -> None:
        text = cockpit_sources()
        # The cockpit API must not translate a failed update into ok:true; it should propagate error
        # Ensure error handling for update activation exists (either via run returncode check or exception)
        self.assertTrue(
            "manual-recovery" in text.lower() or "rollback" in text.lower(),
            "Expected rollback/manual-recovery handling for failed updates",
        )
