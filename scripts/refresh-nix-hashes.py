#!/usr/bin/env python3
"""Write the hashes of the Nix build that belong to the versions in this tree.

Renovate changes versions but cannot compute these hashes. Nix is not needed;
the Nix build verifies every hash.
"""

from __future__ import annotations

import json
import pathlib
import re
import runpy
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
VENDOR = ROOT / "scripts/go-vendor-hash.py"


def download(url: str) -> bytes:
    command = ["curl", "--fail", "--silent", "--show-error", "--location", "--retry", "3", "--max-time", "120", url]
    return subprocess.run(command, stdout=subprocess.PIPE, check=True).stdout


def replace(text: str, pattern: str, value: str) -> str:
    """Replace the first group of the only match."""
    found = list(re.finditer(pattern, text))
    if len(found) != 1:
        raise SystemExit(f"{len(found)} places match {pattern}")
    return text[: found[0].start(1)] + value + text[found[0].end(1) :]


def toolchain(text: str, releases: list[dict]) -> str:
    """Take the checksums of the pinned Go release from the list of go.dev."""
    version = re.findall(r'version = "([0-9.]+)";', text)[0]
    files = {
        f"{item['os']}-{item['arch']}": item["sha256"]
        for release in releases
        if release["version"] == f"go{version}"
        for item in release["files"]
        if item["kind"] == "archive"
    }
    for platform in re.findall(r'(\S+) = "[a-f0-9]{64}";', text):
        text = replace(text, rf'{platform} = "([a-f0-9]{{64}})";', files[platform])
    return text


def github_package(text: str) -> str:
    """Hash the source of a package that fetches the tag v<version> from GitHub."""
    version, owner, repo = (re.findall(rf'{name} = "([^"]+)";', text)[0] for name in ("version", "owner", "repo"))
    archive = download(f"https://github.com/{owner}/{repo}/archive/refs/tags/v{version}.tar.gz")
    with tempfile.TemporaryDirectory() as raw:
        # Hangar has a link to an absolute path, which tarfile refuses. Nothing follows it.
        subprocess.run(["tar", "--extract", "--gzip", "--directory", raw], input=archive, check=True)
        (source,) = pathlib.Path(raw).iterdir()
        return replace(text, r'\bhash = "([^"]+)";', runpy.run_path(str(VENDOR))["nar_sri"](source))


def update(path: pathlib.Path, text: str) -> None:
    if path.read_text(encoding="utf-8") != text:
        path.write_text(text, encoding="utf-8")
        print(path.relative_to(ROOT))


def main() -> int:
    compiler = ROOT / "go/toolchain.nix"
    releases = json.loads(download("https://go.dev/dl/?mode=json&include=all"))
    update(compiler, toolchain(compiler.read_text(encoding="utf-8"), releases))

    commands = ROOT / "modules/nas/internal/secret-tools.nix"
    vendor = subprocess.run([sys.executable, VENDOR], stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
    update(commands, replace(commands.read_text(encoding="utf-8"), r'vendorHash = "([^"]+)";', vendor))

    for package in sorted((ROOT / "packages").glob("*/default.nix")):
        text = package.read_text(encoding="utf-8")
        if "fetchFromGitHub {" in text:
            update(package, github_package(text))
    return 0


if __name__ == "__main__":
    sys.exit(main())
