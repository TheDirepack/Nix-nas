from __future__ import annotations

import ast
import json
import textwrap
import types
import unittest
from typing import Any

from repo_test_utils import keepass_sources, text


def blueprint_block(blueprint: str, marker: str) -> str:
    lines = blueprint.splitlines()
    block: list[str] = []
    for line in lines[lines.index(marker) + 1 :]:
        if line and not line.startswith("        "):
            break
        block.append(line)
    return textwrap.dedent("\n".join(block)).rstrip() + "\n"


class ContractTests(unittest.TestCase):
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

    def test_vaultwarden_web_route_requires_its_access_capability(self) -> None:
        seed = text("modules/nas/config/managed-services-seed-v2.nix")
        self.assertIn(
            '(pathRoute [ "/vault" ] (httpTarget vaultwardenPort) (identity "access"))',
            seed,
        )
        self.assertNotIn('(pathRoute [ "/vault" ] (httpTarget vaultwardenPort) { mode = "upstream"; })', seed)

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


if __name__ == "__main__":
    unittest.main()
