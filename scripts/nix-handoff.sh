#!/usr/bin/env bash
# Move what this commit builds itself from one CI runner to the next. Paths from
# the public cache are only listed: each runner fetches those from the signed
# upstream cache, so nothing here needs its own keys, deltas or checksums.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

systems=(
  .#nixosConfigurations.nas-qemu.config.system.build.toplevel
  .#checks.x86_64-linux.nas-vm.driver
  .#checks.x86_64-linux.nas-vm-encrypted.driver
)

usage() {
  printf 'usage: nix-handoff.sh save|import DIRECTORY\n' >&2
  exit 2
}
(($# == 2)) || usage
dir=$2

case "$1" in
  save)
    mkdir -p -- "$dir"
    # The ready system is a build check; no later runner uses it.
    nix build --no-link -L "${systems[@]}" .#nixosConfigurations.nas-ci-ready.config.system.build.toplevel
    signatures=$(nix path-info --recursive --sigs "${systems[@]}")
    awk '/[[:space:]]cache\.nixos\.org-1:/ { print $1 }' <<<"$signatures" | sort >"$dir/upstream.paths"
    awk '!/[[:space:]]cache\.nixos\.org-1:/ { print $1 }' <<<"$signatures" | sort >"$dir/local.paths"
    [[ -s "$dir/upstream.paths" && -s "$dir/local.paths" ]] || {
      printf 'nix-handoff: the closure has no local or no upstream paths\n' >&2
      exit 1
    }
    # One export stream; xargs could split it.
    mapfile -t local_paths <"$dir/local.paths"
    nix-store --export "${local_paths[@]}" | gzip -1 >"$dir/local.nar.gz"
    printf 'nix-handoff: %d local paths (%s), %d from upstream\n' "$(wc -l <"$dir/local.paths")" \
      "$(du -h "$dir/local.nar.gz" | cut -f1)" "$(wc -l <"$dir/upstream.paths")"
    ;;
  import)
    # An import needs its references first.
    xargs nix-store --realise <"$dir/upstream.paths" >/dev/null
    gzip -dc "$dir/local.nar.gz" | nix-store --import >/dev/null
    xargs nix-store --check-validity <"$dir/local.paths"
    ;;
  *) usage ;;
esac
