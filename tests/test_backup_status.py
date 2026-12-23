"""The policy that Nix writes must have exactly the fields that the CLI loads."""

from __future__ import annotations

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class BackupPolicyWiringTests(unittest.TestCase):
    def test_nix_runtime_policy_has_exactly_the_fields_the_cli_loads(self) -> None:
        policy = (ROOT / "modules/nas/internal/backup-policy.nix").read_text(encoding="utf-8")
        written: set[str] = set()
        for line in policy.split("  runtime = {", 1)[1].split("\n  };", 1)[0].splitlines():
            line = line.strip()
            if line.startswith("inherit "):
                written.update(line.removeprefix("inherit ").rstrip(";").split())
            elif "=" in line:
                written.add(line.split("=", 1)[0].strip())
        source = (ROOT / "go/internal/backupstatus/policy.go").read_text(encoding="utf-8")
        loaded = set(re.findall(r'`json:"(\w+)"`', source.split("type policyFile struct {", 1)[1].split("\n}", 1)[0]))
        self.assertEqual(written, loaded)


if __name__ == "__main__":
    unittest.main()
