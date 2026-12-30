#!/usr/bin/env bash
# usage: drop-stale-network-policies.sh CONFIG ZONES
# A policy of the applications names a network by the number of its zone, and the
# numbers move when a network is added or removed. Until the next apply, which needs an
# unlocked NAS, such a policy would open another network, or name a zone that is gone,
# and then firewalld refuses its whole configuration. This runs before the zones in
# CONFIG are replaced with those in ZONES, and removes the policies of a network that
# is not the same in both.
set -euo pipefail
config=$1 zones=$2

network() { grep -oE '<short>[^<]*|<interface name="[^"]*"' "$1" 2>/dev/null || true; }

for policy in "$config"/policies/nv2*.xml; do
  [[ -f "$policy" ]] || continue
  while IFS= read -r zone; do
    before="$(network "$config/zones/$zone.xml")"
    if [[ -z "$before" || "$before" != "$(network "$zones/$zone.xml")" ]]; then
      echo "The network of $zone changed. $(basename "$policy" .xml) is removed until the applications are applied again." >&2
      rm -f -- "$policy" "$policy.old"
      break
    fi
  done < <(grep -oE '"nas-net[0-9]+"' "$policy" | tr -d '"')
done
