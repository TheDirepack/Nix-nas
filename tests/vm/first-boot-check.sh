#!/usr/bin/env bash
# Runs as root in the NAS that the installer image made, before anyone used it.
set -Eeuo pipefail
trap 'echo "first-boot-check: line $LINENO failed: $BASH_COMMAND" >&2' ERR
firmware=$1 data_disk=$2

if [[ "$firmware" == uefi ]]; then
  [[ -d /sys/firmware/efi ]]
  [[ "$(findmnt --noheadings --output FSTYPE /boot)" == vfat ]]
else
  [[ ! -d /sys/firmware/efi ]]
fi
[[ "$(hostname)" == nas-test ]]
[[ "$(lsblk --noheadings --output LABEL "$(findmnt --noheadings --output SOURCE /)")" == nixos ]]
# The installer wrote only to the disk that was confirmed.
[[ -z "$(wipefs --no-act --noheadings "$data_disk")" ]]

[[ "$(passwd --status root | cut -d ' ' -f 2)" == L ]]
[[ "$(stat --format '%U %a' /var/lib/nas/recovery-password-hash)" == "root 600" ]]
[[ ! -e /swapfile ]]
cmp /etc/nas-setup/installation-enrollment /var/lib/nas-setup/installation-enrollment

config=/etc/nixos/machine
grep -q 'fileSystems."/"' "$config/hardware-configuration.nix"
[[ ! -e "$config/hardware-scan.nix" ]]
grep -q 'networking.hostName = "nas-test";' "$config/local.nix"
if grep -q '"00000000"' "$config/local.nix"; then
  echo "the host ID is still the placeholder" >&2
  exit 1
fi
# A clone must be clean, or the first update stops at a changed file.
if [[ -e /etc/nixos/nixos-nas/.git ]]; then
  [[ -z "$(git -C /etc/nixos/nixos-nas status --porcelain)" ]]
fi
systemctl --failed --no-legend --plain
echo "First boot check passed ($firmware)"
