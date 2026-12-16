from __future__ import annotations

import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def keepass_sources() -> str:
    """The KeePass secret system: its Nix packaging plus every Go source."""
    parts = [text("modules/nas/internal/secret-tools.nix")]
    for path in sorted((ROOT / "go").rglob("*.go")):
        if not path.name.endswith("_test.go"):
            parts.append(path.read_text(encoding="utf-8"))
    return "\n".join(parts)


def cockpit_sources() -> str:
    """The Cockpit worker: every non-test Go source of internal/cockpitapi."""
    directory = ROOT / "go" / "internal" / "cockpitapi"
    return "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(directory.glob("*.go"))
        if not path.name.endswith("_test.go")
    )


def go_setup_sources() -> str:
    """The nas-setup orchestrator: every non-test Go source of internal/nassetup and cmd/nas-setup."""
    paths = [
        *sorted((ROOT / "go" / "internal" / "nassetup").glob("*.go")),
        *sorted((ROOT / "go" / "cmd" / "nas-setup").glob("*.go")),
    ]
    return "\n".join(path.read_text(encoding="utf-8") for path in paths if not path.name.endswith("_test.go"))
