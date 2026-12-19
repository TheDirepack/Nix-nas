from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))

from tests import v2_reference_spec as v2  # noqa: E402
from tests.repo_test_utils import cockpit_sources  # noqa: E402


def text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


class Alpha18HardeningContracts(unittest.TestCase):
    def test_managed_services_v2_schema_is_the_service_authority(self) -> None:
        schema = json.loads(text("schemas/managed-services-v3.schema.json"))
        spec = text("go/internal/v2spec/compile.go")
        default_module = text("modules/nas/default.nix")
        self.assertEqual(schema["properties"]["schemaVersion"]["const"], 3)
        self.assertIn("func (s *Schema) Compile", spec)
        for module in (
            "managed-services.nix",
            "managed-services-seed-v2.nix",
        ):
            self.assertIn(module, default_module)
        self.assertNotIn("managed-services-v2.nix", default_module)
        self.assertFalse((ROOT / "modules/nas/internal/feature-catalog.nix").exists())
        self.assertFalse((ROOT / "modules/nas/internal/service-registry.nix").exists())
        self.assertFalse((ROOT / "schemas/service-registry.schema.json").exists())

    def test_flake_exports_modules_directly(self) -> None:
        flake = text("flake.nix")
        self.assertFalse((ROOT / "nas-module.nix").exists())
        self.assertFalse((ROOT / "ai-module.nix").exists())
        self.assertFalse((ROOT / "modules" / "ai").exists())
        self.assertIn("core = import ./modules/nas;", flake)
        self.assertNotIn("./modules/ai", flake)
        default_block = flake.split("default = { ... }:", 1)[1].split("profiles =", 1)[0]
        self.assertIn("copyparty.nixosModules.default", default_block)
        self.assertIn("copyparty.overlays.default", default_block)

    def test_legacy_feature_gate_privilege_surface_is_removed(self) -> None:
        tree = "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for root in (ROOT / "modules", ROOT / "services")
            for path in root.rglob("*")
            if path.is_file() and path.suffix in {".nix", ".py"}
        )
        self.assertNotIn("nas-feature-control", tree)
        self.assertNotIn("nas-feature-gate", tree)
        self.assertNotIn("nas-on-demand-gate", tree)
        self.assertNotIn("nas-feature-apply", tree)
        self.assertFalse((ROOT / "modules/nas/config/managed-services-legacy-disable.nix").exists())

    def test_cockpit_mutations_dispatch_through_compiled_v2_owner_units(self) -> None:
        source = cockpit_sources()
        self.assertIn('service.WorkloadKind != "job"', source)
        self.assertIn('unit.Role == "owner"', source)
        self.assertNotIn("nas-zfs-manual-snapshot.service", source)

    def test_setup_and_account_inputs_have_closed_schemas(self) -> None:
        validation = text("scripts/validate-repository-data.py")
        for relative in ("schemas/first-run.schema.json", "schemas/account-plan.schema.json"):
            schema = text(relative)
            self.assertIn('"additionalProperties": false', schema)
            self.assertIn(relative, validation)

    def test_nas_commands_use_native_wrappers(self) -> None:
        package = text("modules/nas/internal/account-tools.nix")
        pyproject = text("pyproject.toml")
        self.assertNotIn("buildPythonApplication", package)
        self.assertNotIn("nas-cockpit-api", pyproject)
        for entrypoint in (
            "nas-doctor",
            "nas-identity-sync",
            "nas-setup",
            "nas-state",
        ):
            self.assertIn(f'"cmd/{entrypoint}"', package)
            self.assertNotIn(f'{entrypoint} = "', pyproject)
        tools = text("modules/nas/internal/secret-tools.nix")
        self.assertIn('name = "nas-managed-services-control";', tools)
        self.assertIn('name = "nas-managed-session";', tools)
        for retired in ("nas-feature-control", "nas-managed-service", "nas-migrate-state", "nas-alert-router"):
            self.assertNotIn(f'{retired} = "', pyproject)

    def test_preflight_and_release_publication_distinguish_complete_evidence(self) -> None:
        preflight = text("scripts/preflight.sh")
        package = text("scripts/package-release.sh")
        self.assertIn("NAS_PREFLIGHT_REQUIRE_COMPLETE", preflight)
        self.assertIn("write_status partial", preflight)
        self.assertIn("--source-only", package)
        self.assertIn("provenance", package)
        self.assertIn("MANIFEST.sha256", package)

    def test_backup_policy_requires_disk_staging_and_independent_recovery(self) -> None:
        options = text("modules/nas/options/operations.nix")
        storage = text("modules/nas/config/storage-monitoring.nix")
        validation = text("modules/nas/config/validation.nix")
        self.assertIn('default = "/var/lib/nas-backup/staging";', options)
        self.assertIn("stagingMinFreeBytes", options)
        self.assertIn("backupStage", storage)
        self.assertNotIn("/run/nas-backup-stage", storage)
        policy = text("modules/nas/internal/backup-policy.nix")
        self.assertIn("import ../internal/backup-policy.nix", validation)
        self.assertIn("backupPolicy.assertions", validation)
        self.assertIn("backup.allowSamePoolRepository", policy)

    def test_firewall_baseline_is_exact_and_cockpit_fails_closed(self) -> None:
        firewall = text("modules/nas/config/network-firewall.nix")
        system = text("modules/nas/config/system.nix")
        caddy = text("modules/nas/config/caddy-bootstrap.nix")
        self.assertIn("nas-firewall-baseline", firewall)
        self.assertIn("nas-management-network-guard", firewall)
        self.assertIn("nas-owned-zone.xml", firewall)
        self.assertIn("--query-service", firewall)
        self.assertIn("--query-port", firewall)
        self.assertIn("systemd.sockets.cockpit.enable = false;", system)
        self.assertIn("nas-management-network-guard.service", caddy)

    def test_authentik_has_one_non_secret_config_channel_and_distinct_runtime_dirs(self) -> None:
        services = text("modules/nas/config/application-services.nix")
        self.assertIn('AUTHENTIK_LISTEN__HTTP = "127.0.0.1:${toString authentikOutpostPort}";', services)
        self.assertNotIn("AUTHENTIK_WEB__", services)
        for directory in ("authentik-migrate", "authentik-worker", "authentik-server"):
            self.assertIn(f'RuntimeDirectory = "{directory}";', services)

    def test_local_processes_cannot_hijack_or_drive_trusted_loopback_listeners(self) -> None:
        base = text("modules/nas/internal/base.nix")
        caddy = text("modules/nas/config/caddy-bootstrap.nix")
        system = text("modules/nas/config/system.nix")
        options = text("modules/nas/options/core.nix")
        validation = text("modules/nas/config/validation.nix")
        services = text("modules/nas/config/application-services.nix")

        # Caddy's admin API can rewrite every route, so it must not be on TCP.
        self.assertIn('caddyAdminAddress = "unix//run/caddy/admin.sock";', base)
        reverse_proxy = text("modules/nas/config/reverse-proxy.nix")
        self.assertIn("  admin ${caddyAdminAddress}\n", caddy)
        self.assertIn('globalConfig = "admin ${caddyAdminAddress}";', reverse_proxy)
        self.assertIn('systemd.services.caddy.serviceConfig.RuntimeDirectory = "caddy";', caddy)
        self.assertIn('systemd.services.caddy.serviceConfig.RuntimeDirectoryMode = "0700";', caddy)

        # Forward-auth trusts whatever answers these ports: keep them privileged.
        port = re.search(r"authentikPort = (\d+);", base)
        outpost = re.search(r"authentikOutpostPort = lib.mkOption \{.*?default = (\d+);", options, re.S)
        assert port and outpost
        self.assertLess(int(port.group(1)), 1024)
        self.assertLess(int(outpost.group(1)), 1024)
        self.assertIn("cfg.identity.authentikOutpostPort < 1024", validation)
        self.assertEqual(services.count('AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];'), 2)
        shared = services[
            services.index("  authentikServiceConfig = {") : services.index(
                "  };", services.index("  authentikServiceConfig = {")
            )
        ]
        self.assertNotIn("CAP_NET_BIND_SERVICE", shared, "only the server and outpost may bind privileged ports")

        # Credential-less loopback admin APIs accept only named local users.
        self.assertIn(
            "networking.nftables.tables.nas-loopback-guard = lib.mkIf (loopbackClientGuards != [ ]) {", system
        )
        self.assertIn("          ${lib.concatMapStrings loopbackGuardRule loopbackClientGuards}\n", system)
        self.assertIn("meta skuid != { 0,", system)
        self.assertIn("reject with tcp reset", system)
        for port in ("port = syncthingGuiPort;", "port = cfg.observability.grafana.port;"):
            self.assertIn(port, system)

        # Root-consumed boot credentials live outside the authentik-owned tree.
        self.assertIn('bootstrapAuthentikCredentialDir = "${bootstrapRuntimeRoot}/authentik-credentials";', base)
        self.assertIn('"d ${bootstrapAuthentikCredentialDir} 0700 root root -"', services)
        self.assertNotIn('"$target/authentik/api-token"', services)

    def test_host_compatibility_policy_is_not_hidden_in_reusable_module(self) -> None:
        reusable = "\n".join(path.read_text(encoding="utf-8") for path in (ROOT / "modules").rglob("*.nix"))
        self.assertNotRegex(reusable, r"system\.stateVersion\s*=")
        self.assertIn('system.stateVersion = "26.05";', text("local.nix"))
        self.assertIn('[ "x86_64-linux" ]', text("modules/nas/internal/base.nix"))

    def test_victoriametrics_stack_uses_upstream_alertmanager(self) -> None:
        observability = text("modules/nas/config/observability.nix")
        integration = text("modules/nas/config/alertmanager-ntfy.nix")
        seed = text("modules/nas/config/managed-services-seed-v2.nix")
        active_source = "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for root in (ROOT / "modules", ROOT / "services")
            for path in root.rglob("*")
            if path.is_file() and path.suffix in {".nix", ".py"}
        )
        self.assertIn("services.victoriametrics", observability)
        self.assertIn("services.telegraf", observability)
        self.assertIn("services.prometheus.alertmanager", observability)
        self.assertIn("services.prometheus.alertmanager-ntfy", observability)
        self.assertIn('daemon "alertmanager.service"', seed)
        self.assertIn('credentialPath = "/run/nas-alertmanager-ntfy/config.yml";', integration)
        self.assertIn("nas-alertmanager-ntfy-config", integration)
        self.assertNotIn("nas-alert-router", active_source)
        self.assertFalse((ROOT / "services/nas_alert_router.py").exists())

    def test_alertmanager_public_prefix_is_stripped_for_root_backend(self) -> None:
        seed = text("modules/nas/config/managed-services-seed-v2.nix")
        route = seed.split('routes.web = (pathRoute [ "/alerts/" ]', 1)[1].split("};", 1)[0]
        self.assertIn('proxy.stripPrefix = "/alerts";', route)
        observability = text("modules/nas/config/observability.nix")
        self.assertIn('webExternalUrl = "${siteOrigin}/alerts/";', observability)
        self.assertIn('"--web.route-prefix=/"', observability)

    def test_mutable_state_has_versioned_export_diff_validate_and_restore(self) -> None:
        state = text("go/internal/nasstate/cli.go")
        schema = text("schemas/state-bundle.schema.json")
        self.assertIn("nas-state", text("modules/nas/internal/account-tools.nix"))
        for command in ("export", "validate", "diff", "restore"):
            self.assertIn(f'"{command}":', state)
        self.assertIn('"const": 2', schema)
        self.assertIn("registryDigest", schema)
        self.assertIn("rollbackBundle", text("go/internal/nasstate/restore.go"))

    def test_profiles_keep_optional_services_out_of_base_defaults(self) -> None:
        flake = text("flake.nix")
        for profile in ("core-storage", "identity-sharing", "observability", "virtualization"):
            self.assertIn(profile, flake)
            self.assertTrue((ROOT / "modules/profiles" / f"{profile}.nix").is_file())
        self.assertFalse((ROOT / "modules/profiles/local-ai.nix").exists())

    def test_ai_only_runtime_helpers_remain_removed(self) -> None:
        self.assertEqual(list((ROOT / "services").glob("nas_ai_*.py")), [])
        self.assertFalse((ROOT / "services/nas_coding_agent.py").exists())
        go_sources = "".join(path.read_text(encoding="utf-8") for path in (ROOT / "go").rglob("*.go"))
        self.assertNotIn("huggingface", go_sources.lower())

    def test_cockpit_search_keywords_exclude_removed_ai_application(self) -> None:
        manifests = ["cockpit/src/manifest.json"]
        # Preflight treats an absent distribution as a deferred bundle build, so the
        # source manifest is the contract and the built copy is checked only when it exists.
        if (ROOT / "cockpit/dist/manifest.json").exists():
            manifests.append("cockpit/dist/manifest.json")
        for relative in manifests:
            with self.subTest(path=relative):
                manifest = json.loads(text(relative))
                for entry in manifest["menu"].values():
                    for keywords in entry.get("keywords", []):
                        self.assertNotIn("ai", [word.lower() for word in keywords["matches"]])

    def test_active_runtime_and_bundle_references_exclude_removed_ai_paths(self) -> None:
        for relative, retired in (
            ("docs/src/reference/runtime-paths.md", "<zfsRoot>/ai"),
            ("docs/development/state-bundle-scope.md", "AI data"),
            ("docs/development/vm-testing.md", "AI application archives"),
        ):
            with self.subTest(path=relative):
                self.assertNotIn(retired, text(relative))

    def test_documented_dependency_example_validates_for_daemon_services(self) -> None:
        section = text("docs/development/managed-services-v2-spec.md").split("## 8. Dependencies", 1)[1]
        example = section.split("```yaml\n", 1)[1].split("```", 1)[0]
        dependencies = v2.parse_yaml_text(example)["dependencies"]
        self.assertEqual({dependency["service"] for dependency in dependencies}, {"postgresql", "victoriametrics"})
        services: dict[str, dict] = {
            name: {
                "name": name,
                "workload": {"kind": "daemon"},
                "runtime": {"type": "systemd", "unit": f"app-{name}.service"},
            }
            for name in ("postgresql", "victoriametrics", "example")
        }
        services["victoriametrics"]["readiness"] = {"probes": [{"type": "tcp", "host": "127.0.0.1", "port": 8428}]}
        services["example"]["dependencies"] = dependencies
        try:
            effective = v2.compile_document(
                {"schemaVersion": 3, "services": services},
                v2.load_schema(ROOT / "schemas/managed-services-v3.schema.json"),
            )
        except v2.ManagedServicesV2Error as exc:
            self.fail(f"Documented daemon dependencies must validate: {exc}")
        self.assertIn(
            {"service": "postgresql", "condition": "started"}, effective["services"]["example"]["dependencies"]
        )

    def test_mkforce_and_version_contracts_remain_machine_checked(self) -> None:
        for script in ("check-mkforce.py", "check-version.py"):
            result = subprocess.run(
                ["python3", str(ROOT / "scripts" / script)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
