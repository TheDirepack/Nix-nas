#!/usr/bin/env bash
# Build the installer image and put it with its checksum and SBOM into a directory.
set -Eeuo pipefail

if (($# != 1)) || [[ "$1" == -* ]]; then
  echo "Usage: $0 OUTPUT_DIR" >&2
  exit 2
fi
mkdir -p -- "$1"
output_dir="$(cd -- "$1" && pwd -P)"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
name="nixos-nas-$(tr -d '[:space:]' < VERSION)-installer"

image="$(nix build -L --no-link --print-out-paths .#installer-iso)"
packages="$(nix build -L --no-link --print-out-paths .#nixosConfigurations.installer.config.system.build.installerPackages)"
size="$(stat --format %s -- "$image/iso/$name.iso")"
# GitHub refuses a release file of 2 GiB.
((size < 2147483648)) || { echo "the image has $size bytes; a release file must be smaller than 2 GiB" >&2; exit 1; }

install -m 0644 -- "$image/iso/$name.iso" "$output_dir/$name.iso"
(cd -- "$output_dir" && sha256sum -- "$name.iso" > "$name.iso.sha256")
python3 scripts/lib/sbom.py --root . --store-paths "$packages/store-paths" > "$output_dir/$name.cdx.json"
printf 'Built %s.iso, %d MiB\n' "$name" "$((size / 1048576))"
