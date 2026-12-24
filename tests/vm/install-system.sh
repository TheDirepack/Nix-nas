#!/usr/bin/env bash
set -Eeuo pipefail

DISK="${NAS_INSTALL_DISK:-/dev/vda}"
SOURCE="${NAS_INSTALL_SOURCE:-/mnt-source}"
TARGET="${NAS_INSTALL_TARGET:-/mnt}"
SSH_PUBLIC_KEY="${NAS_INSTALL_SSH_PUBLIC_KEY:-}"
FLAKE="${NAS_INSTALL_FLAKE:-nas-qemu}"
HOST_CACHE="${NAS_INSTALL_HOST_CACHE:-0}"
# With 1, the disk already holds the system of the installer image, and this
# script only adds a generation with the test fixtures.
KEEP_DISK="${NAS_INSTALL_KEEP_DISK:-0}"

[[ -b "$DISK" ]] || { echo "Installer disk is missing: $DISK" >&2; exit 2; }
[[ -f "$SOURCE/flake.nix" ]] || { echo "NAS source flake is missing: $SOURCE" >&2; exit 2; }
[[ -f "$SSH_PUBLIC_KEY" ]] || { echo "Ephemeral SSH public key is missing: $SSH_PUBLIC_KEY" >&2; exit 2; }
[[ ! -L "$SSH_PUBLIC_KEY" ]] || { echo "Ephemeral SSH public key must not be a symlink" >&2; exit 2; }

swapoff -a || true
umount -R "$TARGET" 2>/dev/null || true
if [[ "$KEEP_DISK" != 1 ]]; then
  wipefs --all --force "$DISK"
  parted --script "$DISK" \
    mklabel msdos \
    mkpart primary ext4 1MiB 100% \
    set 1 boot on
  udevadm settle
  mkfs.ext4 -F -L nixos "${DISK}1"
fi
install -d -m 0755 "$TARGET"
mount -t ext4 /dev/disk/by-label/nixos "$TARGET"

# Building the complete appliance closure can briefly exceed the installer
# VM's physical memory. Provide guest-local swap instead of reducing coverage.
swap_file="$TARGET/swapfile"
if [[ ! -e "$swap_file" ]]; then
  fallocate -l "${NAS_INSTALL_SWAP_GIB:-8}G" "$swap_file"
  chmod 0600 "$swap_file"
  mkswap "$swap_file" >/dev/null
fi
swapon "$swap_file" 2>/dev/null || true

export NIX_CONFIG="experimental-features = nix-command flakes"
# shellcheck source=/dev/null
source "$SOURCE/scripts/lib/nas-qemu-cache.sh"
nas_qemu_guest_cache_options "$HOST_CACHE" /run/nas-qemu-cache
install_args=(--flake "path:$SOURCE#$FLAKE" "${NAS_QEMU_GUEST_CACHE_OPTIONS[@]}")
nixos-install \
  --root "$TARGET" \
  "${install_args[@]}" \
  --no-root-passwd \
  --option accept-flake-config true \
  --option max-jobs 1 \
  --option cores 0 \
  --option warn-dirty false

if [[ "$KEEP_DISK" != 1 ]]; then
  bash "$SOURCE/scripts/enroll-installation.sh" "$TARGET"
fi

# Later stages check that no activation path loses unrelated state.
install -d -m 0755 "$TARGET/var/lib/nas-install-test"
printf '%s\n' preserve-me > "$TARGET/var/lib/nas-install-test/reinstall-sentinel"

admin_home="$TARGET/home/admin"
[[ -d "$admin_home" ]] || { echo "Installed admin home is missing: $admin_home" >&2; exit 2; }
install -d -m 0700 "$admin_home/.ssh"
install -m 0600 "$SSH_PUBLIC_KEY" "$admin_home/.ssh/authorized_keys"
chown --reference="$admin_home" "$admin_home/.ssh" "$admin_home/.ssh/authorized_keys"

sync
echo "NIXOS_NAS_INSTALL_COMPLETE"
