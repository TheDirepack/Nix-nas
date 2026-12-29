#!/usr/bin/env python3
"""Check relative links, and the names of programs and units, in the hand-written documentation."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
# Programs and units such as nas-doctor or nas-storage-replication.service.
NAME_RE = re.compile(r"(?<![\w./-])nas-[a-z0-9]+(?:-[a-z0-9]+)*(?:\.(?:service|timer|socket|path|target)\b)?")
CODE = ("modules", "go", "scripts", "cockpit/src", "setup", "web", "tests", "flake.nix")
EXAMPLES = {"nas-hostname"}
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
SOURCES = [
    ROOT / "README.md",
    ROOT / "AGENTS.md",
    ROOT / "CONTRIBUTING.md",
    ROOT / "SECURITY.md",
    *sorted((ROOT / "docs/development").glob("*.md")),
    *sorted((ROOT / "docs/operator").glob("*.md")),
    *sorted((ROOT / "docs/src").rglob("*.md")),
]
# The installed handbook adds these pages at build time.
GENERATED = (ROOT / "modules/nas/internal/documentation-tools.nix").read_text(encoding="utf-8")


def code_names() -> set[str]:
    names = set(EXAMPLES)
    for entry in CODE:
        path = ROOT / entry
        for source in [path] if path.is_file() else path.rglob("*"):
            if source.is_file() and not {"node_modules", "dist"} & set(source.parts):
                content = source.read_text(errors="ignore")
                names.update(re.findall(r"nas-[a-z0-9]+(?:-[a-z0-9]+)*", content))
                names.update(re.findall(r"nas-[a-z0-9-]+\.(?:service|timer|socket|path|target)\b", content))
                units = re.findall(r"\b(service|timer|socket|path|target)s\.\"?(nas-[a-z0-9-]+)", content)
                names.update(f"{name}.{kind}" for kind, name in units)
    return names


def main() -> int:
    errors: list[str] = []
    known = code_names()
    checked = 0
    for source in SOURCES:
        content = source.read_text(encoding="utf-8")
        for name in sorted(set(NAME_RE.findall(content)) - known):
            errors.append(f"{source.relative_to(ROOT)}: nothing is called {name}")
        for raw_target in LINK_RE.findall(content):
            target = raw_target.strip().split(maxsplit=1)[0].strip("<>")
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            relative = target.split("#", maxsplit=1)[0].split("?", maxsplit=1)[0]
            if not relative:
                continue
            checked += 1
            destination = (source.parent / relative).resolve()
            try:
                destination.relative_to(ROOT)
            except ValueError:
                errors.append(f"{source.relative_to(ROOT)}: link escapes repository: {target}")
                continue
            if destination.parent == ROOT / "docs/src/reference" and destination.name in GENERATED:
                continue
            if not destination.exists():
                errors.append(f"{source.relative_to(ROOT)}: missing target: {target}")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"documentation links ok: {checked} relative links")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
