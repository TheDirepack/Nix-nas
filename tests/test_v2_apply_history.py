from __future__ import annotations

import fcntl
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
SCHEMA = ROOT / "schemas" / "managed-services-v3.schema.json"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

import nas_v2_apply as v2apply  # noqa: E402
import nas_v2_editor as editor  # noqa: E402


@unittest.skipUnless(shutil.which("git"), "git is required")
class V2ApplyHistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        # Keep legacy apply-worker storage preparation inside the test fixture.
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.object(v2apply, "_SERVICE_APP_ROOT", root / "apps"))

    def test_unpublished_apply_requires_history(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            paths = v2apply.ApplyPaths(
                desired=root / "services.yaml",
                schema=SCHEMA,
                platform=None,
                effective=root / "candidate" / "effective.json",
                plan=root / "candidate" / "plan.json",
                unpublished_generation=True,
            )
            with self.assertRaisesRegex(v2apply.SystemdProjectionError, "requires guarded history"):
                v2apply.apply(paths)
            self.assertFalse(paths.effective.parent.exists())

    def test_unpublished_apply_stages_all_projections_and_records_the_revision(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            desired = root / "services.yaml"
            desired.write_text("schemaVersion: 3\nservices: {}\n", encoding="utf-8")
            candidate = root / "candidate"
            history = root / "history.git"
            paths = v2apply.ApplyPaths(
                desired=desired,
                schema=SCHEMA,
                platform=None,
                effective=candidate / "effective.json",
                plan=candidate / "plan.json",
                history_repository=history,
                unpublished_generation=True,
            )
            caddy = v2apply.CaddyProjection(candidate / "Caddyfile", "caddy")
            portal = v2apply.PortalProjection(candidate / "portal.json")
            systemd = v2apply.SystemdProjection(
                candidate / "systemd", "systemd-analyze", sys.executable, SERVICES, "systemctl", "uv"
            )
            firewalld = v2apply.FirewalldProjection(candidate / "firewalld", "internal")
            with mock.patch.object(v2apply, "validate_caddyfile"):
                plan = v2apply.apply(paths, caddy=caddy, portal=portal, systemd=systemd, firewalld=firewalld)

            expected = {
                paths.effective,
                paths.plan,
                caddy.output,
                portal.output,
                systemd.output_dir / "manifest.json",
                firewalld.output_dir / "manifest.json",
            }
            self.assertEqual({path for path in candidate.rglob("*") if path.is_file()}, expected)
            self.assertEqual(plan["changedFiles"], sorted(map(str, expected)))
            self.assertEqual(json.loads(paths.plan.read_bytes()), plan)
            revision = subprocess.check_output(["git", f"--git-dir={history}", "rev-parse", "HEAD"], text=True)
            self.assertEqual(plan["desiredRevision"], revision.strip())

    def test_history_revision_and_compile_share_one_authority_lock(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            schema = root / "schema.json"
            schema.write_text(SCHEMA.read_text(encoding="utf-8"), encoding="utf-8")
            desired = root / "services.yaml"
            original = "schemaVersion: 3\nservices: {}\n"
            replacement = (
                "schemaVersion: 3\n"
                "services:\n"
                "  later:\n"
                "    name: Later\n"
                "    workload:\n"
                "      kind: daemon\n"
                "    runtime:\n"
                "      type: systemd\n"
                "      unit: later.service\n"
            )
            desired.write_text(original, encoding="utf-8")
            history = root / "history.git"
            paths = v2apply.ApplyPaths(
                desired=desired,
                schema=schema,
                platform=None,
                effective=root / "effective.json",
                plan=root / "plan.json",
                history_repository=history,
            )

            compile_entered = threading.Event()
            allow_compile = threading.Event()
            apply_result: dict[str, object] = {}
            apply_error: list[BaseException] = []
            original_compile = v2apply._compile_paths_inner

            def paused_compile(inner_paths: v2apply.ApplyPaths):
                compile_entered.set()
                if not allow_compile.wait(timeout=30):
                    raise RuntimeError("test timed out waiting to resume compilation")
                return original_compile(inner_paths)

            def run_apply() -> None:
                try:
                    apply_result.update(v2apply.apply(paths))
                except BaseException as exc:  # pragma: no cover - surfaced below
                    apply_error.append(exc)

            with mock.patch("nas_v2_apply._compile_paths_inner", side_effect=paused_compile):
                apply_thread = threading.Thread(target=run_apply)
                apply_thread.start()
                try:
                    self.assertTrue(compile_entered.wait(timeout=30))
                    lock_path = desired.with_name(f".{desired.name}.lock")
                    with lock_path.open("a+") as probe:
                        with self.assertRaises(BlockingIOError, msg="compiler released the authority lock"):
                            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    allow_compile.set()
                    apply_thread.join(timeout=30)

            self.assertFalse(apply_thread.is_alive())
            if apply_error:
                raise apply_error[0]

            editor.replace_document(
                replacement,
                desired_path=desired,
                schema_path=schema,
                platform_path=None,
            )

            revision = str(apply_result["desiredRevision"])
            git_head = subprocess.check_output(
                ["git", f"--git-dir={history}", "rev-parse", "HEAD"],
                text=True,
            ).strip()
            committed = subprocess.check_output(
                [
                    "git",
                    f"--git-dir={history}",
                    f"--work-tree={root}",
                    "show",
                    "HEAD:services.yaml",
                ],
                text=True,
            )
            self.assertEqual(revision, git_head)
            self.assertEqual(committed, original)
            self.assertEqual(desired.read_text(encoding="utf-8"), replacement)


if __name__ == "__main__":
    unittest.main()
