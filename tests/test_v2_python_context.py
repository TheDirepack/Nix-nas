from __future__ import annotations

import unittest

from repo_test_utils import text


class V2PythonContextTests(unittest.TestCase):
    def test_managed_vm_xml_uses_the_go_runtime(self) -> None:
        shell = text("flake.nix").split("devShells.x86_64-linux.test =", 1)[1].split("shellHook", 1)[0]
        self.assertNotIn("defusedxml", shell)
        self.assertIn("vm-project", text("go/cmd/nas-v2/main.go"))

    def test_source_path_is_declared_only_in_shared_context(self) -> None:
        self.assertIn("v2Source = ../../../services;", text("modules/nas/internal/v2-tools.nix"))
        for module in ("managed-services", "managed-services-authentik-blueprint"):
            with self.subTest(module=module):
                source = text(f"modules/nas/config/{module}.nix")
                self.assertIn("v2Source = nasInternal.v2Source;", source)
                self.assertNotIn("v2Source = ../../../services;", source)

    def test_installed_v2_entrypoints_share_the_multicall_binary(self) -> None:
        drivers = {
            "managed-services": ("apply",),
            "managed-services-transactions": ("guard",),
            "storage-monitoring": ("backup-prepare", "backup-cleanup", "backup-verify"),
        }
        for module, commands in drivers.items():
            with self.subTest(module=module):
                source = text(f"modules/nas/config/{module}.nix")
                for command in commands:
                    self.assertIn(f"${{nasInternal.nasV2}}/bin/nas-v2 {command}", source)
                self.assertNotIn("v2PythonCore", source)
