from __future__ import annotations

import ast
import json
import textwrap
import types
import unittest
from typing import Any

from repo_test_utils import ROOT, keepass_sources, text


def blueprint_block(blueprint: str, marker: str) -> str:
    lines = blueprint.splitlines()
    block: list[str] = []
    for line in lines[lines.index(marker) + 1 :]:
        if line and not line.startswith("        "):
            break
        block.append(line)
    return textwrap.dedent("\n".join(block)).rstrip() + "\n"


class ContractTests(unittest.TestCase):
    def test_authentik_replaces_retired_identity_stack(self) -> None:
        paths = [
            *sorted((ROOT / "modules").rglob("*.nix")),
            *sorted((ROOT / "services").glob("*.py")),
            *sorted((ROOT / "web").rglob("*.html")),
            ROOT / "local.nix",
            ROOT / "flake.nix",
        ]
        found_authentik = False
        for path in paths:
            source = path.read_text(encoding="utf-8", errors="replace").lower()
            found_authentik = found_authentik or "authentik" in source
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertNotRegex(source, r"\b(?:lldap|authelia)\b")
        self.assertTrue(found_authentik, "no active source file references Authentik")

    def test_keepass_password_is_interactive_or_cockpit_stdin_and_never_persisted(self) -> None:
        secrets = keepass_sources()
        unlock = text("cockpit/src/api.js")
        self.assertIn("keepassxc-cli", secrets)
        self.assertNotIn("--pw-stdin", secrets)
        self.assertIn("WithStdin(secret.Lines(", secrets)
        self.assertIn("quiet.Lflag &^= unix.ECHO", secrets)
        self.assertIn('"activate-stdin":', secrets)
        self.assertIn('"activate-setup-stdin":', secrets)
        self.assertIn('ignore := []string{"--job-mode=ignore-dependencies"}', secrets)
        self.assertIn('superuser: "require"', unlock)
        self.assertIn("process.input", unlock)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", secrets)

    def test_authentik_token_authorities_are_separate(self) -> None:
        secrets = keepass_sources()
        identity = (
            text("go/internal/identity/authentik.go")
            + text("go/internal/identity/model.go")
            + text("go/cmd/nas-identity-sync/main.go")
        )
        self.assertIn("authentik-bootstrap-token", secrets)
        self.assertIn("authentik-api-token", secrets)
        self.assertIn("authentik-outpost-token", secrets)
        self.assertIn("set-authentik-runtime-stdin", secrets)
        self.assertIn("runtimeClient", identity)

    def test_secret_reactivation_probes_the_configured_authentik_path(self) -> None:
        # Ordering (readiness, then the proxy outpost, then commit) is
        # exercised by tests/test_nas_secrets_blackbox.py.
        self.assertIn(
            'authentikReadyUrl = "http://127.0.0.1:${toString authentikPort}${cfg.identity.authentikPath}-/health/ready/";',
            text("modules/nas/internal/secret-tools.nix"),
        )

    def test_copyparty_is_the_only_share_authority(self) -> None:
        identity = (
            text("go/internal/identity/authentik.go")
            + text("go/internal/identity/model.go")
            + text("go/cmd/nas-identity-sync/main.go")
        )
        system = text("modules/nas/config/system.nix")
        services = text("modules/nas/config/application-services.nix")
        self.assertNotIn("render_copyparty", identity)
        self.assertNotIn("nasSharePath", identity)
        self.assertNotIn("GENERATED_CONFIG", identity)
        self.assertIn('copypartyUserSeed = pkgs.writeText "00-local-overrides.conf"', system)
        self.assertIn("[/shares/admin/copyparty-config]", system)
        self.assertIn("[/shares/users/''${u%+application.copyparty.files}]", system)
        self.assertIn("rwmd.: ''${u}", system)
        self.assertIn("shr-who: auth", system)
        self.assertIn('"shr-adm" = "@nas_admin";', services)
        self.assertIn('"idp-store" = 3;', services)

    def test_copyparty_sandbox_uses_prepared_share_root_and_resolves_identity(self) -> None:
        services = text("modules/nas/config/systemd-services.nix")
        copyparty = services.split("copyparty = {", 1)[1].split("nas-vm-storage =", 1)[0]
        self.assertIn('requires = [ "nas-copyparty-share-root.service" ];', copyparty)
        self.assertNotIn("ExecStartPre", copyparty)
        self.assertIn('BindReadOnlyPaths = lib.mkAfter [ "/etc/passwd" ];', copyparty)

    def test_syncthing_waits_for_its_zfs_share_namespace(self) -> None:
        services = text("modules/nas/config/systemd-services.nix")
        syncthing = services.split("syncthing = lib.mkIf cfg.syncthing.enable {", 1)[1].split("syncthing-init =", 1)[0]
        self.assertIn('requires = [ "nas-zfs-mount-guard.service" "nas-copyparty-share-root.service" ];', syncthing)
        self.assertIn('after = [ "nas-zfs-mount-guard.service" "nas-copyparty-share-root.service"', syncthing)
        self.assertIn('ReadWritePaths = [ syncthingDataDir "${shareRoot}/users" ];', syncthing)

    def test_vaultwarden_uses_the_zfs_state_path_without_systemd_state_directory(self) -> None:
        services = text("modules/nas/config/application-services.nix")
        vaultwarden = services.split("systemd.services.vaultwarden", 1)[1].split("config.systemd.services", 1)[0]
        self.assertIn('serviceConfig.StateDirectory = lib.mkForce "";', vaultwarden)
        self.assertIn("serviceConfig.ReadWritePaths = [ vaultwardenDataDir ];", vaultwarden)
        self.assertIn("vaultwardenDataDir", vaultwarden)

    def test_caddy_ca_export_does_not_wait_on_caddy_during_reconciliation(self) -> None:
        services = text("modules/nas/config/systemd-services.nix")
        ca_export = services.split("nas-caddy-ca-export = lib.mkIf cfg.vaultwarden.enable {", 1)[1].split(
            "vaultwarden = lib.mkIf cfg.vaultwarden.enable {", 1
        )[0]
        vaultwarden = services.split("vaultwarden = lib.mkIf cfg.vaultwarden.enable {", 1)[1].split(
            "backup-vaultwarden =", 1
        )[0]
        self.assertNotIn('requires = [ "caddy.service" ];', ca_export)
        self.assertNotIn('after = [ "caddy.service" ];', ca_export)
        self.assertIn("[[ -r ${caddyInternalCaPath} ]]", ca_export)
        self.assertIn('before = [ "vaultwarden.service" ];', ca_export)
        self.assertIn('requires = [ "nas-caddy-ca-export.service" "nas-zfs-mount-guard.service" ];', vaultwarden)

    def test_vaultwarden_web_route_requires_its_access_capability(self) -> None:
        seed = text("modules/nas/config/managed-services-seed-v2.nix")
        self.assertIn(
            '(pathRoute [ "/vault" ] (httpTarget vaultwardenPort) (identity "access"))',
            seed,
        )
        self.assertNotIn('(pathRoute [ "/vault" ] (httpTarget vaultwardenPort) { mode = "upstream"; })', seed)

    def test_user_settings_are_authentik_owned(self) -> None:
        proxy = text("modules/nas/config/reverse-proxy.nix")
        blueprint = text("authentik/blueprints/syncthing/nas-syncthing-user-settings.yaml")
        account_tools = text("modules/nas/internal/account-tools.nix")
        self.assertIn("if/user/", proxy)
        self.assertIn("if/flow/nas-user-settings/", proxy)
        settings_route = proxy.split("handle /settings/syncthing", 1)[1].split("handle /settings*", 1)[0]
        self.assertIn(r"application[.]syncthing[.]access", settings_route)
        self.assertIn("nas_admin", settings_route)
        self.assertNotIn(r"application[.]syncthing[.]admin", settings_route)
        self.assertIn("handle /settings* {", proxy)
        self.assertIn("attributes.nasSyncthingDevices", blueprint)
        self.assertIn("user_creation_mode: never_create", blueprint)
        self.assertIn("nas-user-settings-validate-syncthing-devices", blueprint)
        self.assertIn("validation_policies:", blueprint)
        self.assertNotIn("nasUserSettings", account_tools)
        self.assertFalse((ROOT / "services" / "nas_user_settings.py").exists())

    def test_syncthing_blueprint_is_self_contained_and_installed_once(self) -> None:
        blueprint = text("authentik/blueprints/syncthing/nas-syncthing-user-settings.yaml")
        self.assertIn('blueprints.goauthentik.io/instantiate: "true"', blueprint)
        self.assertNotIn("authentik_rbac.role", blueprint)
        self.assertFalse((ROOT / "authentik/blueprints/nas-user-settings.yaml").exists())
        package = text("modules/nas/internal/account-tools.nix")
        self.assertEqual(
            package.count("${../../../authentik/blueprints/syncthing/nas-syncthing-user-settings.yaml}"), 1
        )
        self.assertIn("${../../../authentik/blueprints/nas-automation.yaml}", package)
        self.assertIn("attributes.nasSyncthingDevices", blueprint)
        self.assertIn("nas-user-settings-validate-syncthing-devices", blueprint)
        self.assertIn("name: nas-user-settings-profile", blueprint)
        self.assertIn("name: nas-user-settings-write", blueprint)
        self.assertIn("slug: nas-user-settings", blueprint)
        self.assertEqual(blueprint.count("!Find ["), 6)

    def test_authentik_blueprint_expressions_are_valid_python(self) -> None:
        blueprint = text("authentik/blueprints/syncthing/nas-syncthing-user-settings.yaml")
        ast.parse(blueprint_block(blueprint, "      initial_value: |"))
        ast.parse(blueprint_block(blueprint, "      expression: |"))

    def test_authentik_accepts_only_devices_the_reconciler_applies(self) -> None:
        expression = blueprint_block(
            text("authentik/blueprints/syncthing/nas-syncthing-user-settings.yaml"), "      expression: |"
        )
        messages: list[str] = []
        scope: dict[str, Any] = {"ak_message": messages.append}
        exec("def policy(request):\n" + textwrap.indent(expression, "    "), scope)

        def accepted(**fields: object) -> bool:
            device = {"deviceID": "AAAAAAA-BBBBBBB-CCCCCCC-DDDDDDD-EEEEEEE-FFFFFFF-GGGGGGG-HHHHHHH", **fields}
            prompt = {"attributes.nasSyncthingDevices": json.dumps([device])}
            messages.clear()
            result = scope["policy"](types.SimpleNamespace(context={"prompt_data": prompt}))
            self.assertEqual(not result, bool(messages))
            return result

        cases = json.loads(text("tests/fixtures/syncthing-addresses.json"))
        for address in cases["accepted"]:
            self.assertTrue(accepted(addresses=[address]), address)
        for address in cases["refused"]:
            self.assertFalse(accepted(addresses=["dynamic", address]), address)
        for name in ("Laptop", "", None, " x ", "n" * 128):
            self.assertTrue(accepted(name=name), name)
        for name in ("a\x01b", "a\x7f", " ", 7, "n" * 129):
            self.assertFalse(accepted(name=name), name)

    def test_portal_and_service_routes_are_v2_projected(self) -> None:
        proxy = text("modules/nas/config/reverse-proxy.nix")
        caddy = text("go/cmd/nas-v2/caddy.go")
        projection = caddy
        self.assertIn("redir * ${cfg.identity.authentikPath}if/user/ 303", proxy)
        self.assertNotIn("templates", proxy)
        self.assertNotIn("file_server", proxy)
        self.assertNotIn("nasPortalStatic", proxy)
        self.assertIn("runCaddyProject", caddy)
        self.assertIn("caddy-project", projection)
        self.assertFalse((ROOT / "modules/nas/config/managed-services-migration.nix").exists())
        self.assertFalse((ROOT / "services" / "nas_portal.py").exists())

    def test_canonical_application_capabilities_replace_legacy_groups(self) -> None:
        common = text("go/internal/nascommon/policy.go")
        caddy = text("go/cmd/nas-v2/caddy.go")
        routes = text("go/internal/routerule/routerule.go")
        system = text("modules/nas/config/system.nix")
        self.assertIn("func ApplicationCapabilityGroup", common)
        self.assertIn("func ApplicationCapabilityAllowed", common)
        self.assertIn("routerule.OwnCapability(route.RequiredCapability, route.Service)", caddy)
        self.assertIn('"application."', routes)
        self.assertIn("application.copyparty.files", system)
        self.assertFalse((ROOT / "modules/nas/config/managed-services-identity-migration.nix").exists())
        self.assertFalse((ROOT / "services" / "nas_v2_identity_migrate.py").exists())

    def test_explicit_multi_superuser_group_and_admin_bypass_are_model_owned(self) -> None:
        identity = (
            text("go/internal/identity/authentik.go")
            + text("go/internal/identity/model.go")
            + text("go/cmd/nas-identity-sync/main.go")
        )
        common = text("go/internal/nascommon/policy.go")
        self.assertIn("No enabled members of", identity)
        self.assertIn("multiple fully trusted administrators", identity)
        self.assertIn("wantSuperuser := role == RoleAdmin()", identity)
        self.assertIn("administratorBypass", common)

    def test_syncthing_reconciler_reads_authentik_attributes_and_v2_capability(self) -> None:
        model = text("go/internal/identity/model.go")
        devices = text("go/internal/syncthing/devices.go")
        self.assertIn("nasSyncthingDevices", model)
        self.assertIn("ResolveV2ServiceCapability", model)
        self.assertIn("ApplicationCapabilityAllowed", model)
        self.assertIn("NAS_V2_SYNCTHING", model)
        self.assertIn("func ExpandAttributeValues", devices)
        self.assertNotIn("atomic_write_device_state", devices)

    def test_no_request_time_legacy_capability_derivation_remains(self) -> None:
        sources = "\n".join(
            path.read_text(encoding="utf-8", errors="replace") for path in sorted((ROOT / "services").glob("*.py"))
        )
        for legacy in ("nas_allow_files", "nas_allow_ai", "nas_allow_vault", "legacyCapability"):
            self.assertNotIn(legacy, sources)


if __name__ == "__main__":
    unittest.main()
