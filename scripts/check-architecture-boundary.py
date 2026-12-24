#!/usr/bin/env python3
"""Reject application-specific knowledge in generic Managed Services V2 code."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

APPLICATION_NAMES = (
    "copyparty",
    "syncthing",
    "vaultwarden",
    "grafana",
    "victoriametrics",
    "telegraf",
    "vmalert",
    "ntfy",
    "nut-webgui",
)

GENERIC_GO_PACKAGES = ("go/cmd/nas-v2", "go/internal/rootedfs", "go/internal/nativerule", "go/internal/appspec")
REQUIRED_GO_FILES = (
    "go/cmd/nas-v2/main.go",
    "go/internal/apply/apply.go",
    "go/internal/appspec/compile.go",
    "go/internal/rootedfs/rootedfs.go",
    "go/internal/generationrule/publication.go",
)

GENERIC_PATHS = (
    *(ROOT / name for name in REQUIRED_GO_FILES),
    *(
        path
        for directory in GENERIC_GO_PACKAGES
        for path in sorted((ROOT / directory).glob("*.go"))
        if not path.name.endswith("_test.go") and str(path.relative_to(ROOT)) not in REQUIRED_GO_FILES
    ),
    ROOT / "modules/nas/config/managed-services.nix",
    ROOT / "modules/nas/config/managed-services-lifecycle.nix",
    ROOT / "modules/nas/config/managed-services-transactions.nix",
    ROOT / "modules/nas/config/managed-services-network-platform.nix",
    ROOT / "modules/nas/config/managed-services-authentik-blueprint.nix",
)


def violations(paths: tuple[pathlib.Path, ...] = GENERIC_PATHS) -> list[tuple[pathlib.Path, str, int]]:
    patterns = {
        name: re.compile(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", re.IGNORECASE) for name in APPLICATION_NAMES
    }
    result: list[tuple[pathlib.Path, str, int]] = []
    for path in paths:
        if not path.is_file():
            raise SystemExit(f"missing generic path: {path}")
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for name, pattern in patterns.items():
                if pattern.search(line):
                    result.append((path.relative_to(ROOT), name, line_number))
    return result


def main() -> int:
    found = violations()
    if found:
        for path, name, line_number in found:
            print(f"architecture boundary violation: {path}:{line_number}: {name}", file=sys.stderr)
        return 1
    print(f"architecture boundary ok: {len(GENERIC_PATHS)} generic paths")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
