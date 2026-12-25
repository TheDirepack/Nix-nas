#!/usr/bin/env bash
set -Eeuo pipefail

if (($# != 1)) || ((EUID != 0)); then
  echo 'Usage as root on the installer: enroll-installation.sh MOUNTED_NEW_ROOT' >&2
  exit 2
fi
root=$(realpath -e -- "$1")
if [[ "$root" == / ]] || ! mountpoint -q -- "$root" || [[ $(stat -c '%d' -- "$root") == $(stat -c '%d' /) ]]; then
  echo 'Select a separately mounted new system root from the installer.' >&2
  exit 2
fi

for path in etc etc/nas-setup var var/lib var/lib/nas-setup; do
  if [[ -L "$root/$path" || ( -e "$root/$path" && ! -d "$root/$path" ) ]]; then
    echo "Unsafe installation directory: $root/$path" >&2
    exit 1
  fi
done

for path in etc/nas-setup/installation-{enrollment,started} var/lib/nas-setup/{installation-enrollment,installation-started,state.json,first-start-journal.json,local-administrator.json}; do
  if [[ -e "$root/$path" || -L "$root/$path" ]]; then
    echo "Installation evidence already exists at $root/$path. Use recovery for an existing appliance." >&2
    exit 1
  fi
done

umask 022
mkdir -p -- "$root/etc/nas-setup" "$root/var/lib/nas-setup"
installation_id=$(cat /proc/sys/kernel/random/uuid)
set -o noclobber
for path in etc/nas-setup var/lib/nas-setup; do
  printf '%s\n' "$installation_id" > "$root/$path/installation-enrollment"
  sync -f -- "$root/$path"
done
