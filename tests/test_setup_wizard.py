"""First-run setup wizard contracts - Nix packaging, Caddy routing, and repo wiring."""

import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

from repo_test_utils import cockpit_sources  # noqa: E402

WIZARD = ROOT / "setup/first-run-wizard"


class TestWizardRouting(unittest.TestCase):
    """Caddy must serve the wizard from the store behind forward-auth."""

    def setUp(self):
        self.bootstrap = (ROOT / "modules/nas/config/caddy-bootstrap.nix").read_text(encoding="utf-8")
        self.full = (ROOT / "modules/nas/config/reverse-proxy.nix").read_text(encoding="utf-8")

    def test_full_proxy_redacts_setup_capabilities_from_access_logs(self):
        self.assertIn("format filter {", self.full)
        self.assertIn("request>headers>X-Nas-Setup-Capability delete", self.full)
        self.assertIn("wrap json", self.full)

    def test_setup_api_reaches_only_the_permissioned_socket(self):
        self.assertNotIn("8980", self.bootstrap)
        self.assertNotIn("127.0.0.1:8980", self.bootstrap)
        self.assertEqual(self.bootstrap.count("reverse_proxy unix//run/nas-setup-api/setup.sock"), 3)


class TestWizardSource(unittest.TestCase):
    """Source-level constraints that keep the bundle buildable and honest."""

    def test_no_runtime_secret_material_in_the_wizard_tree(self):
        # The wizard is a public-static bundle behind forward-auth; it must not
        # embed credentials or generated secrets.
        for source in (WIZARD / "src").rglob("*.js*"):
            text = source.read_text(encoding="utf-8")
            self.assertNotIn("nas-admin-first-boot", text, f"{source.name} embeds bootstrap credentials")

    def test_capability_never_touches_urls_storage_or_logs(self):
        sources = {path: path.read_text(encoding="utf-8") for path in (WIZARD / "src").rglob("*.js*")}
        combined = "\n".join(sources.values())
        self.assertNotIn("api/first-start/job/", combined)
        self.assertNotIn("localStorage", sources[WIZARD / "src/steps/ConfirmStep.jsx"])
        self.assertNotIn("sessionStorage", combined)
        self.assertIn("X-NAS-Setup-Capability", combined)
        self.assertIn("api/first-start/resume", combined)
        self.assertIn("wizard-job-document", combined)

    def test_refreshing_the_plan_clears_the_previous_destructive_confirmation(self):
        index = (WIZARD / "src/index.jsx").read_text(encoding="utf-8")
        refresh = index.split("const refreshPlan = React.useCallback(() => {", 1)[1].split("}, []);", 1)[0]
        self.assertIn("setAllowDestructive(false)", refresh)
        self.assertIn("setPlanRequest", refresh)
        # Every plan refresh (storage step, recovery notice, failed-job recheck) shares it.
        self.assertEqual(index.count("setPlanRequest("), 1)
        self.assertEqual(index.count("onRefresh={refreshPlan}"), 2)
        self.assertEqual(index.count("onRefreshPlan={refreshPlan}"), 1)


class TestSetupApiBoundary(unittest.TestCase):
    """The setup backend listens on a Caddy-only Unix socket with bounded requests."""

    def setUp(self):
        self.services = (ROOT / "modules/nas/config/application-services.nix").read_text(encoding="utf-8")
        start = self.services.index("systemd.services.nas-setup-api = {")
        end = self.services.index("};", start)
        self.unit = self.services[start:end]
        self.backend = cockpit_sources()

    def test_unit_serves_a_permissioned_socket(self):
        self.assertIn("serve --socket-path /run/nas-setup-api/setup.sock", self.unit)
        self.assertNotIn("--bind", self.unit)
        self.assertNotIn("--port", self.unit)
        self.assertNotIn("8980", self.unit)
        self.assertIn('RuntimeDirectory = "nas-setup-api"', self.unit)
        self.assertIn("NAS_CADDY_USER=", self.unit)
        self.assertIn("NAS_CADDY_GROUP=", self.unit)

    def test_unit_admits_only_unix_sockets(self):
        self.assertIn('RestrictAddressFamilies = [ "AF_UNIX" ]', self.unit)
        self.assertNotIn("AF_INET", self.unit)

    def test_backend_has_no_tcp_listener_or_url_capability(self):
        self.assertNotIn("ThreadingHTTPServer", self.backend)
        self.assertNotIn("127.0.0.1:8980", self.backend)
        self.assertNotIn('net.Listen("tcp', self.backend)
        self.assertIn('net.Listen("unix"', self.backend)
        self.assertIn("X-NAS-Setup-Capability", self.backend)
        self.assertIn("/setup/api/first-start/resume", self.backend)


class TestWizardBuildIntegrity(unittest.TestCase):
    """The wizard must carry the same source-bound stale/tampered-output contract as Cockpit."""

    def setUp(self):
        self.helper = ROOT / "scripts" / "frontend-build-integrity.cjs"
        self.build_js = (WIZARD / "build.js").read_text(encoding="utf-8")

    def stage_tree(self, raw: str) -> pathlib.Path:
        """Copy the wizard tree (reusing installed modules) for destructive probes."""
        staged = pathlib.Path(raw) / "wizard"
        shutil.copytree(WIZARD, staged, ignore=shutil.ignore_patterns("node_modules"))
        modules = WIZARD / "node_modules"
        if modules.is_dir():
            os.symlink(modules, staged / "node_modules")
        return staged

    def run_check(self, staged: pathlib.Path) -> subprocess.CompletedProcess[str]:
        # Staged copies live outside the repository tree, so point them at the
        # reviewed helper through the same override the Nix sandbox uses.
        env = {**os.environ, "NAS_FRONTEND_INTEGRITY_HELPER": str(ROOT / "scripts" / "frontend-build-integrity.cjs")}
        return subprocess.run(
            ["node", "build.js", "--check"],
            cwd=staged,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )

    def dist_hashes(self, staged: pathlib.Path) -> dict[str, str]:
        hashes = {}
        for path in sorted((staged / "dist").rglob("*")):
            if path.is_file() and not os.path.islink(path):
                hashes[str(path.relative_to(staged))] = hashlib.sha256(path.read_bytes()).hexdigest()
        return hashes

    def test_check_mode_rejects_stale_source_without_rewriting(self):
        with tempfile.TemporaryDirectory(prefix="nas-wizard-probe-a-") as raw:
            staged = self.stage_tree(raw)
            before = self.dist_hashes(staged)
            with (staged / "src" / "index.jsx").open("a", encoding="utf-8") as handle:
                handle.write("\n// integrity probe\n")
            result = self.run_check(staged)
            self.assertNotEqual(result.returncode, 0, "--check must fail on stale source")
            self.assertIn("stale", (result.stderr + result.stdout).lower())
            self.assertEqual(before, self.dist_hashes(staged), "--check must never rewrite output")

    def test_check_mode_rejects_tampered_output_without_rewriting(self):
        with tempfile.TemporaryDirectory(prefix="nas-wizard-probe-b-") as raw:
            staged = self.stage_tree(raw)
            bundle = staged / "dist" / "first-run-wizard.js"
            with bundle.open("ab") as handle:
                handle.write(b"\n/* integrity probe */\n")
            tampered = self.dist_hashes(staged)
            result = self.run_check(staged)
            self.assertNotEqual(result.returncode, 0, "--check must fail on tampered output")
            output = result.stderr + result.stdout
            self.assertTrue(
                "match" in output.lower() or "stale" in output.lower(),
                f"--check must report a metadata mismatch: {output[:500]}",
            )
            self.assertEqual(tampered, self.dist_hashes(staged), "--check must never rewrite output")

    def test_check_mode_rejects_missing_metadata(self):
        with tempfile.TemporaryDirectory(prefix="nas-wizard-probe-c-") as raw:
            staged = self.stage_tree(raw)
            (staged / "dist" / "build-meta.json").unlink()
            result = self.run_check(staged)
            self.assertNotEqual(result.returncode, 0, "--check must fail on missing build metadata")

    def test_clean_build_restores_check_success(self):
        modules = WIZARD / "node_modules"
        if not (modules / "esbuild").exists():
            self.skipTest("wizard build dependencies are not installed")
        with tempfile.TemporaryDirectory(prefix="nas-wizard-probe-d-") as raw:
            staged = self.stage_tree(raw)
            with (staged / "src" / "index.jsx").open("a", encoding="utf-8") as handle:
                handle.write("\n// integrity probe\n")
            stale = self.run_check(staged)
            self.assertNotEqual(stale.returncode, 0, "stale source must fail before rebuild")
            built = subprocess.run(
                ["node", "build.js"],
                cwd=staged,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=300,
                env={
                    **os.environ,
                    "NODE_ENV": "production",
                    "NAS_FRONTEND_INTEGRITY_HELPER": str(ROOT / "scripts" / "frontend-build-integrity.cjs"),
                },
            )
            self.assertEqual(built.returncode, 0, f"clean rebuild must succeed: {built.stderr[-2000:]}")
            restored = self.run_check(staged)
            self.assertEqual(restored.returncode, 0, f"--check must pass after rebuild: {restored.stderr[-2000:]}")


if __name__ == "__main__":
    unittest.main()
