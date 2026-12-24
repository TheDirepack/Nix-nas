#!/usr/bin/env python3
"""Write a CycloneDX SBOM of a source tree from its lock files.

It lists what the committed locks fix: Go modules, npm packages and flake
inputs. The packages of the installed system come from the nixpkgs input.
"""

from __future__ import annotations

import argparse
import base64
import json
import pathlib
import re
import sys
import urllib.parse
from typing import Any

NPM_LOCKS = ("cockpit/package-lock.json", "setup/first-start-wizard/package-lock.json")


def component(kind: str, name: str, version: str, **extra: Any) -> dict[str, Any]:
    purl = f"pkg:{kind}/{urllib.parse.quote(name)}@{urllib.parse.quote(version)}"
    return {"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl, **extra}


def go_modules(root: pathlib.Path) -> list[dict[str, Any]]:
    text = (root / "go/go.mod").read_text(encoding="utf-8")
    toolchain = re.search(r"^toolchain go(\S+)$", text, re.M)
    modules = re.findall(r"^(?:\t|require )([\w./~-]+\.[\w./~-]+) (v\S+)", text, re.M)
    if toolchain is None or not modules:
        raise ValueError("go/go.mod names no toolchain or no modules")
    return [
        component("golang", "stdlib", toolchain[1]),
        *(component("golang", name, version) for name, version in modules),
    ]


def npm_packages(lock: pathlib.Path) -> list[dict[str, Any]]:
    result = []
    for path, package in json.loads(lock.read_text(encoding="utf-8"))["packages"].items():
        if not path:
            continue
        algorithm, _, digest = package["integrity"].partition("-")
        if algorithm != "sha512":
            raise ValueError(f"{lock}: {path} has no SHA-512 digest")
        result.append(
            component(
                "npm",
                path.rpartition("node_modules/")[2],
                package["version"],
                # Tools of the build are not part of the bundles.
                scope="excluded" if package.get("dev") else "required",
                hashes=[{"alg": "SHA-512", "content": base64.b64decode(digest).hex()}],
            )
        )
    return result


def flake_inputs(root: pathlib.Path) -> list[dict[str, Any]]:
    lock = json.loads((root / "flake.lock").read_text(encoding="utf-8"))
    result = []
    for name, node in lock["nodes"].items():
        if name == lock["root"]:
            continue
        locked = node["locked"]
        if locked["type"] != "github":
            raise ValueError(f"flake input {name} is not from GitHub")
        result.append(
            component(
                "github",
                f"{locked['owner']}/{locked['repo']}".lower(),
                locked["rev"],
                properties=[{"name": "nix:narHash", "value": locked["narHash"]}],
            )
        )
    return result


def document(root: pathlib.Path) -> dict[str, Any]:
    components: dict[str, dict[str, Any]] = {}
    for item in [*go_modules(root), *(p for lock in NPM_LOCKS for p in npm_packages(root / lock)), *flake_inputs(root)]:
        known = components.setdefault(item["bom-ref"], item)
        if item.get("scope") == "required":
            known["scope"] = "required"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "nixos-nas",
                "version": (root / "VERSION").read_text(encoding="utf-8").strip(),
            }
        },
        "components": [components[key] for key in sorted(components)],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, required=True)
    json.dump(document(parser.parse_args().root), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
