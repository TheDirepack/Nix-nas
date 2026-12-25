#!/usr/bin/env python3
"""Print the cache key of a proof: gobra-key.py PACKAGE VERIFIER, in the directory go."""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys

# Raise this when a change of the proof scripts can turn an accepted proof into a
# rejected one. Every saved proof is then made again.
KEY_VERSION = 2

HEADER = re.compile(r"(?m)^// \+gobra$")
ANNOTATION = re.compile(r"\s*//\s*(?:@|\+gobra$|\+build|go:)")


def configuration(root: pathlib.Path, package: str) -> dict:
    config = json.loads((root / "gobra-mod.json").read_text(encoding="utf-8"))["default_job_cfg"]
    job = json.loads((root / package / "gobra.json").read_text(encoding="utf-8"))
    if "includes" in job:
        sys.exit("job includes are relative to the job")
    return config | job


def sources(directory: pathlib.Path, header_only: bool = False) -> list[pathlib.Path]:
    """The files that the verifier reads of a package."""
    return [
        path
        for path in sorted([*directory.glob("*.go"), *directory.glob("*.gobra")])
        if not path.name.endswith("_test.go")
        and not (header_only and not HEADER.search(path.read_text(encoding="utf-8")))
    ]


def functions(lines: list[str]) -> list[tuple[int, int, int]]:
    """The first contract line, the first line and the last line of each function."""
    found = []
    for start, line in enumerate(lines):
        if not line.startswith("func "):
            continue
        end = start
        # A ghost function without a body ends with its signature.
        if line.endswith(("{", "(", ",")):
            while end < len(lines) and lines[end] != "}":
                end += 1
        first = start
        while first > 0 and lines[first - 1].startswith("//"):
            first -= 1
        found.append((first, start, end))
    return found


def without_comments(lines: list[str]) -> list[str]:
    # A raw string can hold lines that look like comments.
    if any(line.count("`") % 2 for line in lines):
        return lines
    return [line for line in lines if line.strip() and (not line.lstrip().startswith("//") or ANNOTATION.match(line))]


def interface(lines: list[str]) -> list[str]:
    """What an importing package gets: everything but the bodies of impure functions.

    The verifier uses an imported function by its contract. The body of a pure
    function is a part of its contract.
    """
    dropped: set[int] = set()
    ghost = []
    inside = False
    for line in lines:
        inside = inside or "/*@" in line
        ghost.append(inside)
        inside = inside and "@*/" not in line
    for first, start, end in functions(lines):
        if ghost[start] or any(re.search(r"\bpure\b", line) for line in lines[first:start]):
            continue
        head = start
        while head < end and not lines[head].endswith("{"):
            head += 1
        dropped.update(range(head + 1, end))
    return [line for number, line in enumerate(lines) if number not in dropped]


def proof_key(package: str, verifier: str) -> str:
    """Hash everything that the verdict of a proof depends on."""
    root = pathlib.Path()
    config = configuration(root, package)
    module = re.escape(config["module"])
    includes = [root / include for include in config["includes"]]
    header_only = config.get("only_files_with_header", False)
    record = [f"key {KEY_VERSION} {package}", f"verifier {verifier}", json.dumps(config, sort_keys=True)]
    seen: set[pathlib.Path] = set()
    pending = [root / package]
    while pending:
        directory = pending.pop()
        if directory in seen:
            continue
        seen.add(directory)
        own = directory == root / package
        for path in sources(directory, header_only and own):
            text = path.read_text(encoding="utf-8")
            lines = without_comments(text.splitlines())
            for name in re.findall(rf"{module}/([\w./-]+)", "\n".join(lines)):
                if (root / name).is_dir():
                    pending.append(root / name)
            for name in re.findall(r"[\"`]([\w.-]+(?:/[\w.-]+)*)[\"`]", "\n".join(lines)):
                pending += [place / name for place in includes if place != root and (place / name).is_dir()]
            if not own and path.suffix == ".go":
                lines = without_comments(interface(text.splitlines()))
            record.append("\n".join([f"file {path}", *lines]))
    # The order of the walk must not matter.
    head, files = record[:3], sorted(record[3:])
    return hashlib.sha256("\0".join([*head, *files]).encode()).hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    print(proof_key(*sys.argv[1:]))
