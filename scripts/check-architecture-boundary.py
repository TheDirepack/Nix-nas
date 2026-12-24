#!/usr/bin/env python3
"""Check the boundaries of the source.

Generic Managed Services code knows no application, and the Go packages import
only what their layer may use (docs/development/adr-0005-application-packages.md).
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = "github.com/TheDirepack/Nix-nas/go/"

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

# The layers of the application packages. A package imports only layers listed before
# its own; the foundations use each other, and a workflow uses the earlier ones.
FOUNDATIONS = {
    "appmodel",
    "appsource",
    "appspec",
    "compiler",
    "desiredstate",
    "generation",
    "nativetool",
    "readiness",
    "rootedfs",
    "statefile",
    "unitplan",
    "unittext",
}
ADAPTERS = {"authentik", "caddy", "firewalld", "libvirt", "nmstate", "platform", "podman", "storage", "systemd"}
WORKFLOWS = ("appbackup", "projection", "reconcile", "guard", "history", "editor", "apply", "control")
APPLICATION_PACKAGES = FOUNDATIONS | ADAPTERS | set(WORKFLOWS)
# What a rule may use beside other rules: strings and paths without effects.
RULE_IMPORTS = {"errors", "strconv", "strings", "time", "unicode/utf8", "syspath"}

GENERIC_GO_PACKAGES = (
    "go/cmd/nas-v2",
    "go/internal/nativerule",
    *(f"go/internal/{name}" for name in sorted(APPLICATION_PACKAGES)),
)
REQUIRED_GO_FILES = (
    "go/cmd/nas-v2/main.go",
    "go/internal/apply/apply.go",
    "go/internal/appspec/compile.go",
    "go/internal/rootedfs/rootedfs.go",
    "go/internal/applyrule/publication.go",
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


def go_imports(directory: pathlib.Path) -> set[str]:
    """The imports of a package without its tests; those of this module as cmd/x or internal/x."""
    found: set[str] = set()
    for path in directory.glob("*.go"):
        if path.name.endswith("_test.go"):
            continue
        source = path.read_text(encoding="utf-8")
        for block in re.findall(r"^import (\([^)]*\)|[^\n(]+)", source, re.MULTILINE):
            found.update(name.removeprefix(MODULE) for name in re.findall(r'"([^"]+)"', block))
    return found


def layer_fault(package: str, imported: str) -> str:
    """Why a package may not import another one, or an empty string."""
    if imported.startswith("cmd/"):
        return "nothing imports a command"
    if package.startswith("cmd/"):
        return ""
    name, other = package.removeprefix("internal/"), imported.removeprefix("internal/")
    if name.endswith("rule"):
        return "" if other in RULE_IMPORTS or other.endswith("rule") else "a rule has no effects"
    if other not in APPLICATION_PACKAGES or name not in APPLICATION_PACKAGES:
        return ""
    if name in FOUNDATIONS:
        return "" if other in FOUNDATIONS else "a foundation knows no adapter and no workflow"
    if name in ADAPTERS:
        return "" if other in FOUNDATIONS else "an adapter knows neither another adapter nor a workflow"
    if other in WORKFLOWS and WORKFLOWS.index(other) >= WORKFLOWS.index(name):
        return "the workflows build on each other in one order"
    return ""


def layering(root: pathlib.Path = ROOT / "go") -> list[str]:
    result = []
    for directory in sorted(path for path in (*root.glob("cmd/*"), *root.glob("internal/*")) if path.is_dir()):
        package = directory.relative_to(root).as_posix()
        for imported in sorted(go_imports(directory)):
            if fault := layer_fault(package, imported):
                result.append(f"go/{package} imports {imported}: {fault}")
    return result


def main() -> int:
    missing = sorted(name for name in APPLICATION_PACKAGES if not (ROOT / "go/internal" / name).is_dir())
    if missing:
        raise SystemExit(f"missing application packages: {', '.join(missing)}")
    layers = layering()
    for line in layers:
        print(f"architecture boundary violation: {line}", file=sys.stderr)
    found = violations()
    for path, name, line_number in found:
        print(f"architecture boundary violation: {path}:{line_number}: {name}", file=sys.stderr)
    if found or layers:
        return 1
    print(f"architecture boundary ok: {len(GENERIC_PATHS)} generic paths")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
