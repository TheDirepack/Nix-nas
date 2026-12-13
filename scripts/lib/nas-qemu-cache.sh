# Per-run QEMU binary cache: only signed, read-only NARs enter guests.
# shellcheck shell=bash

nas_qemu_prepare_host_cache() (
  set -euo pipefail
  local source_root=$1 destination=$2 package_upgrade=${3:-0} source_stage=${4:-$1}
  local root key_dir cache_url hash upgrade_ref reviewed_source older_root reviewed_root
  local -a roots=()
  umask 077
  mkdir -p "$destination/public"
  key_dir="$(mktemp -d "$destination/signing.XXXXXX")"
  trap 'rm -rf -- "$key_dir"' EXIT
  case "$package_upgrade" in
    0)
      # The ordinary installer closure is already realized by the producer.
      root="$(cd "$source_root" && nix eval --raw --no-write-lock-file \
        .#nixosConfigurations.nas-qemu.config.system.build.toplevel.outPath)"
      roots+=("$root")
      ;;
    1)
      # This leg installs the pinned older revision and upgrades to the
      # reviewed lock using a distinct configuration. Realize both on the
      # host, where builds can reuse the imported store and native CPU.
      # shellcheck source=/dev/null
      source "$source_stage/tests/vm/package-upgrade-baseline.sh"
      upgrade_ref="nixosConfigurations.$PACKAGE_UPGRADE_FLAKE.config.system.build.toplevel"
      older_root="$(nix build --no-link --print-out-paths --no-write-lock-file \
        --override-input nixpkgs "github:NixOS/nixpkgs/$OLDER_NIXPKGS_REV" \
        "path:$source_stage#$upgrade_ref")"
      # sync_source_to_guest excludes the staging-only selection manifest.
      reviewed_source="$key_dir/reviewed-source"
      mkdir -p "$reviewed_source"
      cp -a "$source_stage/." "$reviewed_source/"
      rm -f -- "$reviewed_source/.nas-source-selection.json"
      reviewed_root="$(nix build --no-link --print-out-paths --no-write-lock-file \
        "path:$reviewed_source#$upgrade_ref")"
      [[ "$older_root" != "$reviewed_root" ]]
      roots+=("$older_root" "$reviewed_root")
      ;;
    *) printf 'invalid package upgrade cache mode: %s\n' "$package_upgrade" >&2; return 2 ;;
  esac
  for root in "${roots[@]}"; do
    [[ "$root" =~ ^/nix/store/[a-z0-9]{32}-[^/[:space:]]+$ ]]
    nix-store --check-validity "$root"
  done
  nix-store --generate-binary-cache-key nas-qemu-run "$key_dir/private" "$destination/public/public-key"
  chmod 0644 "$destination/public/public-key"
  cache_url="file://$destination/public?compression=zstd&compression-level=1&priority=10&secret-key=$key_dir/private"
  nix copy --to "$cache_url" "${roots[@]}"
  for root in "${roots[@]}"; do
    hash="${root##*/}"
    hash="${hash%%-*}"
    grep -q '^Sig: nas-qemu-run:' "$destination/public/$hash.narinfo"
    printf 'Host Nix cache root ready: %s\n' "$root"
  done
  chmod -R a+rX "$destination/public"
  printf 'Host Nix cache ready (%s)\n' "$(du -sh "$destination/public" | cut -f1)"
)

nas_qemu_guest_cache_options() {
  local enabled=$1 cache_dir=$2 public_key
  NAS_QEMU_GUEST_CACHE_OPTIONS=()
  case "$enabled" in
    0) return 0 ;;
    1) ;;
    *) printf 'invalid host cache mode: %s\n' "$enabled" >&2; return 2 ;;
  esac
  install -d -m 0755 "$cache_dir" || return
  mount -t 9p -o ro,trans=virtio,version=9p2000.L,msize=1048576 nas-nix-cache "$cache_dir" || return
  public_key="$(cat "$cache_dir/public-key")" || return
  [[ "$public_key" =~ ^nas-qemu-run:[A-Za-z0-9+/]{43}=$ ]] || {
    printf 'invalid QEMU host cache public key\n' >&2
    return 2
  }
  # Keep normal signature checks and existing public substituters enabled.
  # Options are consumed by the sourcing scripts.
  # shellcheck disable=SC2034
  NAS_QEMU_GUEST_CACHE_OPTIONS=(
    --option extra-substituters "file://$cache_dir"
    --option extra-trusted-public-keys "$public_key"
  )
  printf 'Using signed read-only host Nix cache at %s\n' "$cache_dir"
}
