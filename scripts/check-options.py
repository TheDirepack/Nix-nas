#!/usr/bin/env python3
"""Check the options and units of the appliance, which tests/nixos/options.nix reports as JSON.

An option that nothing reads promises an effect it does not have. A document
that names a missing option gives an instruction that fails. A port that the
list of the appliance does not name can be taken by an application.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
# Host, unit, and Authentik Basic-attribute names such as nas.local and
# nas.basic.<service>.* are not NixOS options.
MENTION = re.compile(
    r"(?<![\w./@-])nas(?!\.(?:local|example|service|timer|basic)\b)(?:\.[a-z][A-Za-z0-9]*)+(?![\w-]*[(/])"
)


def unread(options: list[str]) -> list[str]:
    source = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((ROOT / "modules").rglob("*.nix"))
        if path.parent.name != "options"
    )
    words = set(re.findall(r"[\w'-]+", source))
    # Two parts tell the many "enable" options apart. A module can also read a
    # whole group, and then only the last part is a word of its own.
    return [
        name
        for name in options
        if name.split(".")[-1] not in words
        or (name.endswith(".enable") and not re.search(rf"\b{re.escape(name.split('.')[-2])}\.enable\b", source))
    ]


def unknown_mentions(options: list[str]) -> list[str]:
    problems = []
    groups = {name[: match.start()] for name in options for match in re.finditer(r"\.|$", name)}
    for path in sorted((ROOT / "docs").rglob("*.md")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for name in MENTION.findall(line):
                # Below an option of the type "attribute set" the parts are free.
                if name not in groups and not any(name.startswith(f"{option}.") for option in options):
                    problems.append(f"{path.relative_to(ROOT)}:{number}: there is no option {name}")
    return problems


def main() -> int:
    report = json.load(sys.stdin)
    options = report["options"]
    problems = [f"nothing reads the option {name}" for name in unread(options)]
    problems += [f"nasInternal.appliancePorts lacks the port of {name}" for name in report["unlistedPorts"]]
    problems += unknown_mentions(options)
    problems += report["unitProblems"]
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print(f"options ok: {len(options)} are read, and the documents name no other")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
