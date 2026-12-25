#!/usr/bin/env bash
# The change and the test of disks on simulated disks, in a pool of its own.
# usage: disks.sh
set -Eeuo pipefail

pool=nasdisktest
module=/sys/bus/pseudo/drivers/scsi_debug
answer=$(mktemp)

fail() { printf 'disks: %s\n' "$*" >&2; cat "$answer" >&2; exit 1; }
cleanup() {
  zpool destroy -f "$pool" 2>/dev/null || true
  udevadm settle || true
  modprobe -r scsi_debug 2>/dev/null || true
  rm -f "$answer"
}
trap 'printf "disks: line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2; zpool status "$pool" >&2 || true; cat "$answer" >&2 || true' ERR
trap cleanup EXIT
wait_until() {
  local text=$1 deadline=$((SECONDS + 180))
  shift
  until "$@"; do
    ((SECONDS < deadline)) || fail "$text"
    sleep 1
  done
}

overview() { nas-cockpit-api disks >"$answer"; }
in_pool() { overview && jq -e --arg pool "$pool" ".pools[] | select(.name == \$pool) | $1" "$answer" >/dev/null; }
# The name in /dev/disk/by-id of a disk by its number.
simulated() { overview && jq -er --argjson at "$1" '[.unused[] | select(.model == "scsi_debug")][$at].path' "$answer"; }
request() { jq -cn --arg pool "$pool" --arg action "$1" "{pool: \$pool, action: \$action} + $2"; }
api() { jq -cn --argjson request "$2" '{request: $request}' | nas-cockpit-api "$1" >"$answer" 2>&1; }
review() { api disks-review "$1"; }
# Makes a change as the page does. $2 changes what the administrator confirms.
change() {
  review "$1"
  api disks-change "$(jq -c --argjson request "$1" \
    "\$request + {reviewed, confirmed: [.erases[].name]} ${2:-}" "$answer")"
}
# The answer has to name the reason $1.
refused() {
  local reason=$1
  shift
  ! "$@" || fail "accepted, although $reason"
  grep -F -- "$reason" "$answer" >/dev/null || fail "refused, but not because $reason"
}
settled() { in_pool '.state == "ONLINE" and (.task | not)'; }
tested() {
  overview &&
    jq -e --arg path "$1" --arg state "$2" '.unused[] | select(.path == $path) | .test.state == $state' "$answer" >/dev/null
}

# Four disks with a memory of their own.
modprobe scsi_debug add_host=4 per_host_store=1 dev_size_mb=80 num_tgts=1
udevadm settle
wait_until "the simulated disks are missing" simulated 3 >/dev/null
first=$(simulated 0)
second=$(simulated 1)
third=$(simulated 2)
fourth=$(simulated 3)
[[ "$first" == /dev/disk/by-id/* ]] || fail "a simulated disk has no stable name: $first"

# A disk with an unreadable place, and the same disk without it.
test_disk=$(request test "{disks: [\"$fourth\"]}")
refused "the serial number does not match" change "$test_disk" '+ {confirmed: ["another disk"]}'
unit=nas-disk-test@${fourth##*/}.service
[[ "$(systemctl is-active "$unit")" == inactive ]] || fail "a refused test runs"
echo 2 >"$module/opts"
change "$test_disk"
wait_until "the test of a broken disk does not fail" tested "$fourth" failed
echo 0 >"$module/opts"
jq -e --arg path "$fourth" '.unused[] | select(.path == $path) | .test.notes | any(contains("bad places"))' "$answer" >/dev/null ||
  fail "the test does not name the bad places"
systemctl reset-failed "$unit"
change "$test_disk"
wait_until "the test of a good disk does not pass" tested "$fourth" passed

zpool create -f -m none "$pool" "$first"
zfs create -o mountpoint="/run/$pool" "$pool/data"
# ZFS slows down the writes to so small a pool.
head -c 3000000 /dev/urandom >"/run/$pool/file"
checksum=$(sha256sum <"/run/$pool/file")
in_pool '.groups[0] | .layout == "single" and .losses == 0' || fail "the new pool is not a single disk"
refused "something uses it" review "$(request test "{disks: [\"$first\"]}")"

overview
group=$(jq -er --arg pool "$pool" '.pools[] | select(.name == $pool) | .groups[0].name' "$answer")
widen=$(request widen "{group: \"$group\", disks: [\"$second\"]}")
refused "a disk changed since the review" change "$widen" '| .reviewed[0].size = "1"'
in_pool '.groups[0].layout == "single"' || fail "a refused change was made"
change "$widen"
wait_until "the second disk does not get a copy" settled
in_pool '.groups[0] | .layout == "mirror" and .losses == 1' || fail "the pool is not a mirror"
refused "the group cannot be added" review "$(request add "{layout: \"single\", disks: [\"$third\"]}")"

# The first disk is pulled out.
echo 1 >"/sys/block/$(basename "$(readlink -f "$first")")/device/delete"
udevadm settle
echo change >"/run/$pool/other"
zpool sync "$pool"
wait_until "the pool does not miss its disk" in_pool '.state == "DEGRADED" and .groups[0].losses == 0'
member=$(jq -er --arg pool "$pool" '.pools[] | select(.name == $pool) | .groups[0].members[] | select(.disk == null) | .id' "$answer")
change "$(request replace "{member: \"$member\", disks: [\"$third\"]}")"
wait_until "the replacement does not finish" settled
in_pool '.groups[0] | .losses == 1 and (.members | length == 2 and all(.disk != null))' || fail "the pool is not whole again"

# The new disk alone has all data.
zpool scrub -w "$pool"
zpool offline "$pool" "$second"
zpool export "$pool"
zpool import -d /dev/disk/by-id "$pool"
[[ "$(sha256sum <"/run/$pool/file")" == "$checksum" ]] || fail "the data changed"
[[ "$(zpool status -j --json-int "$pool" | jq '[.. | .checksum_errors? // 0] | add')" == 0 ]] || fail "a disk returned wrong data"
