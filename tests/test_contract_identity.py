from __future__ import annotations

import ast
import json
import textwrap
import types
import unittest
from typing import Any

from repo_test_utils import text


def blueprint_block(blueprint: str, marker: str) -> str:
    lines = blueprint.splitlines()
    block: list[str] = []
    for line in lines[lines.index(marker) + 1 :]:
        if line and not line.startswith("        "):
            break
        block.append(line)
    return textwrap.dedent("\n".join(block)).rstrip() + "\n"


class ContractTests(unittest.TestCase):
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
            device = {"deviceID": "AAAAAAA-BBBBBBX-CCCCCCC-DDDDDDR-EEEEEEE-FFFFFFL-GGGGGGG-HHHHHHF", **fields}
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
        for name in ("Laptop", None, " x ", "n" * 128):
            self.assertTrue(accepted(name=name), name)
        for name in ("a\x01b", "a\x7f", "", " ", 0, False, [], {}, 7, "n" * 129):
            self.assertFalse(accepted(name=name), name)


if __name__ == "__main__":
    unittest.main()
