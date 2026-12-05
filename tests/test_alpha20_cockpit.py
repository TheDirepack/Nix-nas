from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def caddy_forward_auth_marker(bootstrap: str) -> str:
    marker = "forward_auth 127.0.0.1:${toString authentikOutpostPort}"
    if marker in bootstrap:
        return marker
    raise AssertionError("outpost forward_auth target missing from bootstrap Caddyfile")


def text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


class Alpha20CockpitContracts(unittest.TestCase):
    def test_public_proxy_enforces_https_without_upstream_technology_headers(self) -> None:
        proxy = text("modules/nas/config/reverse-proxy.nix")
        self.assertIn("-X-Powered-By", proxy)
        self.assertIn('Strict-Transport-Security "max-age=31536000"', proxy)
        self.assertNotIn("unsafe-inline", proxy)
        self.assertNotIn("header_down Content-Security-Policy", proxy)
        for path in ("modules/nas/config/reverse-proxy.nix", "modules/nas/config/caddy-bootstrap.nix"):
            public_proxy = text(path)
            self.assertIn('Cross-Origin-Embedder-Policy "require-corp"', public_proxy)
            self.assertIn('Cross-Origin-Opener-Policy "same-origin"', public_proxy)
            self.assertIn('Cross-Origin-Resource-Policy "same-origin"', public_proxy)
        browser = text("cockpit/e2e/final-vm.spec.mjs")
        self.assertIn('response.headers()["strict-transport-security"]', browser)
        self.assertIn('response.headers()["x-powered-by"]', browser)

    def test_authentik_accessibility_backport_patches_source_for_all_consumers(self) -> None:
        patch = text("authentik/patches/authentik-accessibility.patch")
        self.assertIn("web/src/flow/components/ak-brand-footer.ts", patch)
        self.assertIn("+        background-color: #151515;", patch)
        self.assertNotIn("web/src/styles/authentik/components/Login/login.css", patch)
        packages = text("modules/nas/internal/authentik-package.nix")
        account_tools = text("modules/nas/internal/account-tools.nix")
        flake = text("flake.nix")
        self.assertIn("pkgs.authentik.override", packages)
        self.assertIn("authentikPackage = import ./authentik-package.nix", account_tools)
        self.assertIn("authentikBundle = import ./modules/nas/internal/authentik-package.nix", flake)
        self.assertIn("identity = [ authentikBundle postgresql vaultwardenBundle syncthing ];", flake)
        self.assertIn("inherit (qemuSystem) pkgs;", flake)
        self.assertIn(
            'assert qemuSystem.config.systemd.services.authentik.serviceConfig.ExecStart == "${authentikBundle}/bin/ak server"',
            flake,
        )
        self.assertNotIn("identity = [ authentik postgresql", flake)
        self.assertIn("pkgs.applyPatches", packages)
        self.assertIn("authentik-accessibility.patch", packages)
        application = text("modules/nas/config/application-services.nix")
        self.assertNotIn("${pkgs.authentik}/bin/ak", application)
        self.assertIn("${authentikPackage}/bin/ak server", application)
        blueprint = text("modules/nas/config/managed-services-authentik-blueprint.nix")
        self.assertIn("${authentikPackage}/bin/ak apply_blueprint", blueprint)

    def test_stock_cockpit_smart_health_has_its_native_udisks_bus(self) -> None:
        application = text("modules/nas/config/application-services.nix")
        self.assertIn("services.udisks2.enable = true;", application)
        native = text("tests/nixos/integration.nix")
        self.assertIn("/org/freedesktop/UDisks2 org.freedesktop.DBus.ObjectManager GetManagedObjects", native)

    def test_first_start_is_enabled(self) -> None:
        options = text("modules/nas/options/core.nix")
        services = text("modules/nas/config/systemd-services.nix")
        self.assertIn("firstStart = {", options)
        self.assertIn(
            "default = true;",
            options.split("firstStart = {", 1)[1].split("};", 1)[0],
        )
        first_start = services.split("nas-first-start =", 1)[1].split("nas-zfs-unlock =", 1)[0]
        self.assertIn('wantedBy = [ "multi-user.target" ];', first_start)
        self.assertIn("prepare-first-start", first_start)

    def test_cockpit_sits_behind_caddy_authentik_gate(self) -> None:
        application = text("modules/nas/config/application-services.nix")
        bootstrap = text("modules/nas/config/caddy-bootstrap.nix")
        system = text("modules/nas/config/system.nix")
        seed = text("modules/nas/config/managed-services-seed-v2.nix")
        self.assertIn("nas-cockpit-sso", application)
        self.assertIn("--local-session", application)
        self.assertIn("cockpit-bridge", application)
        self.assertIn("path = [ nasCockpitApi nasPythonApplication nasSecrets ];", application)
        self.assertIn("--no-tls", application)
        self.assertIn('partOf = [ "nas-first-start.service" ];', application)
        self.assertNotIn("settings.bearer", application)
        self.assertNotIn("nas-cockpit-oauth", application)
        # Caddy owns authorization: forward auth via the outpost plus the
        # cockpit admin capability (or legacy nas_admin) check before any
        # request reaches Cockpit, and the only upstream is the permissioned
        # Cockpit Unix socket.
        console = bootstrap.split("handle @cockpit {", 1)[1].split("\n  }", 1)[0]
        self.assertIn("${caddyForwardAuth}", console)
        self.assertIn("missingCockpitAdmin", console)
        self.assertIn("respond @missingCockpitAdmin 403", console)
        self.assertIn("application[.]cockpit[.]admin|nas_admin", console)
        self.assertIn("reverse_proxy unix//run/nas-cockpit-sso/ws.sock", console)
        # cockpit-ws must inherit the systemd socket. Any TCP address or port
        # option, in long or short form with an attached or separate value,
        # would restore the retired root-session loopback listener.
        web_service = application.split("cockpitWebService = ", 1)[1].split("cockpitWebServiceArgs = [", 1)[0]
        self.assertIn("${cockpitPatched}/libexec/cockpit-ws", web_service)
        invocation = application.split("cockpitWebServiceArgs = [", 1)[1].split("];", 1)[0]
        self.assertIn("--no-tls", invocation)
        self.assertIn("--local-session", invocation)
        self.assertNotRegex(invocation, r"(?:^|\s)(?:-a|-p|--address|--port)(?:=|\s|$)")
        # The socket unit owns the complete Caddy-only contract; asserting on
        # the whole file would let another socket unit satisfy these checks.
        socket = application.split("systemd.sockets.nas-cockpit-sso = {", 1)[1].split("\n    };", 1)[0]
        self.assertIn('ListenStream = "/run/nas-cockpit-sso/ws.sock";', socket)
        self.assertIn('SocketUser = "root";', socket)
        self.assertIn("SocketGroup = config.services.caddy.group;", socket)
        self.assertIn('SocketMode = "0660";', socket)
        self.assertIn('DirectoryMode = "0755";', socket)
        self.assertIn('Service = "nas-cockpit-sso.service";', socket)
        self.assertIn("RemoveOnStop = true;", socket)
        service = application.split("systemd.services.nas-cockpit-sso = {", 1)[1].split("\n    };", 1)[0]
        self.assertIn('ExecStart = lib.concatStringsSep " " ([ cockpitWebService ] ++ cockpitWebServiceArgs);', service)
        self.assertIn('Sockets = [ "nas-cockpit-sso.socket" ];', service)
        self.assertIn('after = [ "nas-first-start.service" "nas-cockpit-sso.socket" ];', service)
        self.assertIn('SocketBindDeny = "any";', service)
        self.assertIn("systemd.sockets.cockpit.enable = false;", system)
        self.assertNotIn("ConditionPathExists = lib.mkOverride", system)
        cockpit = seed.split("cockpit = {", 1)[1].split("    };\n  };", 1)[0]
        self.assertIn('unit = "nas-cockpit-sso.service";', cockpit)
        self.assertIn('mode = "identity";', cockpit)
        self.assertIn('capability = "admin";', cockpit)

    def test_one_hostname_serves_every_interface_and_cockpit_only_at_its_path(self) -> None:
        base = text("modules/nas/internal/base.nix")
        application = text("modules/nas/config/application-services.nix")
        bootstrap = text("modules/nas/config/caddy-bootstrap.nix")
        proxy = text("modules/nas/config/reverse-proxy.nix")
        managed = text("modules/nas/config/managed-services.nix")
        seed = text("modules/nas/config/managed-services-seed-v2.nix")

        self.assertIn('siteHost = builtins.head (lib.splitString ":" cfg.identity.publicHost);', base)
        self.assertIn('siteOrigin = "https://${cfg.identity.publicHost}";', base)
        for source in (base, application, bootstrap, proxy, managed):
            self.assertNotIn("lanHost", source)
            self.assertNotIn("hostName}.local", source)
        self.assertEqual(bootstrap.count("https://${siteHost} {"), 2)
        self.assertIn("virtualHosts.${siteHost}.extraConfig", proxy)
        self.assertIn("services.caddy.virtualHosts.${nasInternal.siteHost}", managed)

        cockpit = application.split("services.cockpit = {", 1)[1].split("\n    };", 1)[0]
        self.assertIn("allowed-origins = [ siteOrigin ];", cockpit)
        self.assertIn('UrlRoot = "/cockpit";', cockpit)
        self.assertIn('paths = [ "/cockpit" ];', seed)
        self.assertIn('"X-Forwarded-Prefix" = "/cockpit";', seed)
        self.assertIn("@cockpit path /cockpit /cockpit/*\n  handle @cockpit {", bootstrap)
        self.assertNotIn("/console", bootstrap + seed + application)
        self.assertIn('dav = (pathRoute [ "/shares/dav" ]', seed)
        self.assertIn('proxy.stripPrefix = "/shares/dav";', seed)

    def test_cockpit_is_react_patternfly_and_has_no_legacy_dom_renderer(self) -> None:
        package = text("cockpit/package.json")
        index = text("cockpit/src/index.jsx")
        app = text("cockpit/src/app.jsx")
        self.assertIn('"react": "18.3.1"', package)
        self.assertIn('"@patternfly/react-core": "6.7.0"', package)
        self.assertIn("createRoot", index)
        self.assertIn("@patternfly/patternfly/patternfly.css", index)
        self.assertIn('from "@patternfly/react-core"', app)
        for legacy in ("innerHTML", "document.querySelector", "window.confirm"):
            self.assertNotIn(legacy, app)
        for retired in ("nas-render.js", "nas-format.js", "nas.js"):
            self.assertFalse((ROOT / "cockpit/src" / retired).exists())

    def test_starter_kit_build_and_nix_packaging_require_a_complete_bundle(
        self,
    ) -> None:
        build = text("cockpit/build.js")
        packaging = text("modules/nas/internal/documentation-tools.nix")
        preflight = text("scripts/preflight.sh")
        self.assertIn('import("esbuild")', build)
        self.assertIn('import("esbuild-sass-plugin")', build)
        self.assertIn("sourceSha256", build)
        for asset in (
            "manifest.json",
            "index.html",
            "index.js",
            "index.css",
            "build-meta.json",
        ):
            self.assertIn(asset, build)
        self.assertIn("node build.js --check", packaging)
        self.assertIn("cp -R ${cockpitBundle}/.", packaging)
        self.assertIn("cockpit/build.js --check-source", preflight)
        self.assertIn("cockpit/build.js --check", preflight)
        self.assertNotIn("unsafe-inline", text("cockpit/src/manifest.json"))

    def test_password_transport_and_destructive_confirmation_remain_explicit(
        self,
    ) -> None:
        api = text("cockpit/src/api.js")
        operations = text("cockpit/src/pages/operations-page.jsx")
        setup_page = text("cockpit/src/pages/setup-page.jsx")
        self.assertIn("process.input", api)
        self.assertNotIn("nas-secrets", api, "Cockpit never collects the KeePass password")
        self.assertIn("Confirm maintenance action", operations)
        self.assertIn('href="/setup/"', setup_page)
        self.assertNotIn("startFirstRun", setup_page)
        self.assertNotIn('type="password"', setup_page)
        self.assertIn("first-start-reconcile", setup_page)
        wizard = text("setup/first-run-wizard/src/steps/ConfirmStep.jsx")
        self.assertIn("password", wizard)
        self.assertIn("if (plan.requiresDestructiveConfirmation && !allowDestructive) {", wizard)
        self.assertIn("const blocked = planProblem(plan);", wizard)
        plan_state = text("setup/first-run-wizard/src/setup-state.js")
        self.assertIn("if (!/^[0-9a-f]{64}$/.test(plan.planDigest || '')) return", plan_state)
        self.assertIn("planDigest: plan.planDigest,", wizard)
        self.assertIn("allowDestructiveStorage: allowDestructive,", wizard)

    def test_setup_api_can_publish_expected_first_start_status(self) -> None:
        application = text("modules/nas/config/application-services.nix")
        account_tools = text("modules/nas/internal/account-tools.nix")
        start = application.index("systemd.services.nas-setup-api = {")
        end = application.index("};", start)
        block = application[start:end]
        for path in (
            "/var/lib/nas-setup",
            "/var/lib/nas-first-start",
            "/run/nas-first-start",
            "/run/nas-operations",
        ):
            self.assertIn(f'"{path}"', block)
        self.assertIn("export NAS_SETUP_BIN=${nasSetup}/bin/nas-setup", account_tools)
        setup_start = account_tools.index("nasSetup = pkgs.writeShellApplication")
        setup_end = account_tools.index("  mkPathAuthority =", setup_start)
        self.assertIn("pkgs.shadow", account_tools[setup_start:setup_end])

    def test_cockpit_python_bridge_patch_targets_installed_module(self) -> None:
        application = text("modules/nas/config/application-services.nix")
        start = application.index("cockpitPatched = pkgs.cockpit.overrideAttrs")
        end = application.index("  cockpitWebService =", start)
        block = application[start:end]
        self.assertIn("postFixup", block)
        self.assertIn("site-packages/cockpit/channels/dbus.py", block)
        self.assertIn("errno.EINVAL", block)
        self.assertNotIn("postPatch", block)

    def test_syncthing_reconcile_uses_a_durable_generation_journal(self) -> None:
        identity = text("services/nas_identity_sync.py")
        self.assertIn("SYNCTHING_JOURNAL_PATH", identity)
        self.assertIn('"phase": "prepared"', identity)
        self.assertIn("verify_syncthing_configuration", identity)
        self.assertIn('"schemaVersion": 2', identity)

    def test_ci_uses_prerequisite_fanout_and_reusable_build_handoffs(self) -> None:
        workflow = text(".github/workflows/ci.yml")
        qualification = text("scripts/ci-qualification.sh")
        handoff = text(".github/actions/prepare-vm-handoff/action.yml")
        self.assertIn("Shared qualification prerequisites", workflow)
        self.assertIn("Realize pinned test toolchain once", workflow)
        self.assertIn("nix develop .#test -c true", workflow)
        for job_name in (
            "Static code analysis (Python and JavaScript)",
            "Static shell and workflow analysis",
            "Static Nix configuration evaluation",
            "Unit, coverage, and maintainer contracts",
            "Security and generated configuration",
            "Unprivileged hermeticity",
            "Cockpit source, dependencies, and production bundle",
        ):
            self.assertIn(job_name, workflow)
        self.assertGreaterEqual(workflow.count("needs: [prerequisites]"), 7)
        self.assertIn("needs: [unit]", workflow)
        self.assertIn("Qualification gate", workflow)
        self.assertIn("needs: [qualification]", workflow)
        self.assertIn("Prepare reusable build handoff", workflow)
        self.assertIn("Full-stack QEMU integration", workflow)
        self.assertIn("Pipeline summary", workflow)
        self.assertIn("ci-check-report.py", workflow)
        self.assertIn("Source-only repository preflight", qualification)
        self.assertIn("--coverage coverage.json", qualification)
        self.assertIn("vm-bundle-handoff", handoff)
        for retired_gate in (
            "prebuild:",
            "prebuild-gate:",
            "build-gate:",
            "runtime-gate:",
            "final-system-gate:",
            "cache-vm-bundles:",
        ):
            self.assertNotIn(retired_gate, workflow)

    def test_release_ci_runs_installer_final_vm_and_security_checks(self) -> None:
        workflow = text(".github/workflows/ci.yml")
        qualification = text("scripts/ci-qualification.sh")
        final_vm = text("scripts/qemu-final-browser.sh")
        self.assertIn("qemu-test.sh installer", workflow)
        self.assertIn("qemu-final-browser.sh", workflow)
        self.assertIn("zap-automation-scan.sh", final_vm)
        self.assertIn("npm --prefix cockpit audit --audit-level=high", qualification)
        self.assertIn("checks.x86_64-linux", workflow)

    def test_fast_ci_excludes_slow_properties_then_uses_internal_fuzz_parallelism(
        self,
    ) -> None:
        workflow = text(".github/workflows/ci.yml")
        qualification = text("scripts/ci-qualification.sh")
        preflight = text("scripts/preflight.sh")
        security_runner = text("scripts/run-security-tests.py")
        fuzz_runner = text("scripts/run-fuzz.py")
        runner = text("scripts/run-unit-tests.py")
        for name in (
            "test_fuzz_boundaries.py",
            "test_property_invariants.py",
            "test_secret_security_fuzz.py",
        ):
            self.assertIn(f'"{name}"', runner)
        self.assertIn("--group fast", qualification)
        self.assertIn("--group fast", preflight)
        self.assertNotIn("tests.test_secret_security_fuzz", security_runner)
        self.assertIn("scripts/run-fuzz.py --jobs 6", workflow)
        self.assertNotIn("shard:", workflow)
        for shard in (
            "boundaries",
            "custom-inputs",
            "properties",
            "stateful",
            "security",
            "javascript",
            "executable-contracts",
        ):
            self.assertIn(f'"{shard}"', fuzz_runner)
        self.assertIn("timeout-minutes: 240", workflow)

    def test_cache_policy_keeps_dependency_and_vm_reuse_without_pass_caching(
        self,
    ) -> None:
        workflow = text(".github/workflows/ci.yml")
        handoff = text(".github/actions/prepare-vm-handoff/action.yml")
        policy = text(".github/CI_CACHE_POLICY.md")
        self.assertIn("CI_CACHE_SCHEMA", workflow)
        self.assertIn(
            "actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
            workflow,
        )
        self.assertIn(
            "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
            handoff,
        )
        self.assertIn(
            "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
            handoff,
        )
        self.assertIn("vm-bundles.sh", handoff)
        self.assertIn("vm-bundle-handoff", workflow)
        self.assertNotIn(".ci-cache/", workflow)
        self.assertIn("Qualification results are never pass-cached", policy)

    def test_http_adversarial_checks_use_curl_inside_installed_vm_workload(
        self,
    ) -> None:
        config = text("cockpit/e2e/playwright.config.mjs")
        harness = text("scripts/qemu-final-browser.sh")
        http_block = harness.split("run_http_adversarial_contracts()", 1)[1].split('case "$WORKLOAD"', 1)[0]
        self.assertIn("run_http_adversarial_contracts", harness)
        self.assertIn("curl --insecure --silent --show-error", http_block)
        self.assertIn("spoofed identity headers reached protected path", http_block)
        self.assertNotIn('suite === "fuzz"', config)
        self.assertFalse((ROOT / "cockpit/e2e/ui-fuzz.spec.mjs").exists())

    def test_browser_security_keeps_real_browser_engines_for_browser_semantics(
        self,
    ) -> None:
        config = text("cockpit/e2e/playwright.config.mjs")
        server = text("cockpit/e2e/deterministic-server.mjs")
        runtime_stub = text("cockpit/e2e/cockpit-runtime-stub.js")
        deterministic = text("cockpit/e2e/common-xss.spec.mjs")
        security = text("cockpit/e2e/ui-security.spec.mjs")
        vm = text("cockpit/e2e/final-vm.spec.mjs")
        self.assertIn('name: "chromium-final-vm"', config)
        self.assertIn('name: "firefox-final-vm"', config)
        self.assertIn('name: "webkit-final-vm"', config)
        self.assertIn('command: "node e2e/deterministic-server.mjs"', config)
        self.assertIn('"/base1/cockpit.js"', server)
        self.assertIn('name === "cockpit"', runtime_stub)
        for probe in (
            "script-tag",
            "img-onerror",
            "svg-onload",
            "javascript-url",
            "iframe-srcdoc",
        ):
            self.assertIn(probe, deterministic)
        self.assertIn("overview, managed-service label, and source branch stay inert", security)
        self.assertNotIn('document.createElement("span")', security)
        self.assertIn('frame.locator(".nas-actions button").first()', vm)
        self.assertIn("function firstMaintenanceAction", security)
        self.assertIn("anonymous clients see only the Authentik login boundary", vm)
        self.assertNotIn("#login-user-input", vm)
        self.assertIn('page.getByRole("textbox", {name: "Email or Username", exact: true})', vm)
        self.assertIn('page.getByRole("textbox", {name: "Password", exact: true})', vm)
        self.assertIn("node.tabIndex === -1 && node.closest('[aria-hidden=\"true\"]')", vm)
        self.assertIn('await page.goto("/cockpit/")', vm)
        self.assertIn('await page.goto("/cockpit/nas")', vm)
        self.assertNotIn("nixos-nas", vm)
        login = vm.split("async function login(page) {", 1)[1].split("\n}", 1)[0]
        self.assertIn('await page.goto("/cockpit/nas")', login)
        self.assertNotIn('await page.goto("/cockpit/")', login)
        self.assertIn("unexpected interactive element overlaps", vm)


if __name__ == "__main__":
    unittest.main()
