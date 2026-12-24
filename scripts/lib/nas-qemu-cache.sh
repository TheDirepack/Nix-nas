# Per-run QEMU binary cache: only signed, read-only NARs enter guests.
# shellcheck shell=bash

nas_qemu_prepare_host_cache() (
  set -euo pipefail
  local source_root=$1 destination=$2
  local root key_dir cache_url hash
  umask 077
  mkdir -p "$destination/public"
  key_dir="$(mktemp -d "$destination/signing.XXXXXX")"
  trap 'rm -rf -- "$key_dir"' EXIT
  # The installer closure is already realized by the producer.
  root="$(cd "$source_root" && nix eval --raw --no-write-lock-file \
    .#nixosConfigurations.nas-qemu.config.system.build.toplevel.outPath)"
  [[ "$root" =~ ^/nix/store/[a-z0-9]{32}-[^/[:space:]]+$ ]]
  nix-store --check-validity "$root"
  nix-store --generate-binary-cache-key nas-qemu-run "$key_dir/private" "$destination/public/public-key"
  chmod 0644 "$destination/public/public-key"
  cache_url="file://$destination/public?compression=zstd&compression-level=1&priority=10&secret-key=$key_dir/private"
  nix copy --to "$cache_url" "$root"
  hash="${root##*/}"
  hash="${hash%%-*}"
  grep -q '^Sig: nas-qemu-run:' "$destination/public/$hash.narinfo"
  printf 'Host Nix cache root ready: %s\n' "$root"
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
    # Also take the small derivations that nixpkgs prefers to build locally.
    --option always-allow-substitutes true
  )
  printf 'Using signed read-only host Nix cache at %s\n' "$cache_dir"
}
