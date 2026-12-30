#!/usr/bin/env bash
# End-to-end guest test for the Btrfs storage backend with optional per-disk LUKS2 encryption (#314).
set -Eeuo pipefail

PHASE="${1:-all}"
if [[ "$PHASE" == "--phase" ]]; then
  PHASE="${2:-all}"
fi

DISK_A="${NAS_TEST_BTRFS_DISK_A:-/dev/vdb}"
DISK_B="${NAS_TEST_BTRFS_DISK_B:-/dev/vdc}"
DISK_SPARE="${NAS_TEST_BTRFS_DISK_SPARE:-/dev/vdd}"
KEEPASS_PASSWORD="${NAS_TEST_KEEPASS_PASSWORD:-nixos-nas-vm-test-password}"
TEST_TIMEOUT="${NAS_TEST_TIMEOUT:-$(nas_vm_ordinary_wait_seconds)}"
PLAN_PATH=/var/lib/nas-test/setup/btrfs-first-start.json
SETUP_SOCK=/run/nas-setup-api/setup.sock
SETUP_API=http://localhost/setup/api

on_error() {
  local rc=$?
  # Never log BASH_COMMAND: it and its arguments can contain secrets.
  local source_file="${BASH_SOURCE[1]:-${BASH_SOURCE[0]}}"
  local source_line="${BASH_LINENO[0]:-0}"
  local source_function="${FUNCNAME[1]:-main}"
  printf '\nBtrfs VM validation failed with status %s at %s:%s (%s): %s\n' \
    "$rc" "$source_file" "$source_line" "$source_function" \
    "$(nas_vm_source_line "$source_file" "$source_line")" >&2
  systemctl --failed --no-pager >&2 || true
  journalctl -b -n 200 --no-pager >&2 || true
  btrfs filesystem show >&2 || true
  findmnt -t btrfs >&2 || true
  exit "$rc"
}
trap on_error ERR

wait_active() {
  local unit=$1
  # shellcheck disable=SC2016
  timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
    "$TEST_TIMEOUT" bash -c 'until systemctl is-active --quiet "$1"; do sleep 2; done' _ "$unit" || {
    systemctl status "$unit" --no-pager >&2 || true
    fail "timed out waiting for $unit"
  }
}

wait_inactive() {
  local unit=$1
  # shellcheck disable=SC2016
  timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
    "$TEST_TIMEOUT" bash -c 'until ! systemctl is-active --quiet "$1"; do sleep 2; done' _ "$unit" || {
    systemctl status "$unit" --no-pager >&2 || true
    fail "timed out waiting for $unit to stop"
  }
}

prime_nasadmin_sudo() {
  local password
  runuser -u nasadmin -- sudo -n -v >/dev/null 2>&1 && return 0
  password="$(cat /var/lib/nas-test/setup/nasadmin.password)"
  NASADMIN_PASSWORD="$password" expect <<'EXPECT_SUDO' || fail "nasadmin sudo priming failed"
set timeout 30
spawn runuser -u nasadmin -- sudo -v
expect {
  -re "(?i)password.*:" { send "$env(NASADMIN_PASSWORD)\r"; exp_continue }
  eof { }
  timeout { exit 99 }
}
set status [lindex [wait] 3]
exit $status
EXPECT_SUDO
}

run_as_admin() {
  if [[ -r /var/lib/nas-setup/local-administrator.json ]]; then
    prime_nasadmin_sudo
    runuser -u nasadmin -- env -C / HOME=/tank/homes/nasadmin PATH="$PATH" "$@"
  else
    runuser -u admin -- env -C / HOME=/home/admin PATH="$PATH" "$@"
  fi
}

run_as_admin_with_stdin() {
  local timeout_seconds=$1
  shift
  if [[ -r /var/lib/nas-setup/local-administrator.json ]]; then
    prime_nasadmin_sudo
    nas_vm_run_with_secret_stdin "$KEEPASS_PASSWORD" \
      runuser -u nasadmin -- env -C / HOME=/tank/homes/nasadmin PATH="$PATH" \
        timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" "$timeout_seconds" "$@"
  else
    nas_vm_run_with_secret_stdin "$KEEPASS_PASSWORD" \
      runuser -u admin -- env -C / HOME=/home/admin PATH="$PATH" \
        timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" "$timeout_seconds" "$@"
  fi
}

retry_on_operation_busy() {
  local status deadline=$((SECONDS + TEST_TIMEOUT))
  while true; do
    if "$@"; then
      return 0
    else
      status=$?
    fi
    if [[ "$status" != 75 ]] || (( SECONDS >= deadline )); then
      return "$status"
    fi
    sleep 2
  done
}

activate_secrets() {
  retry_on_operation_busy run_as_admin_with_stdin "$(nas_vm_timeout_value secretActivation)" nas-secrets activate-stdin
}

verify_luks_headers() {
  local pool=$1 expected_count=$2 found=0 hdr signature
  shopt -s nullglob
  for hdr in "/var/lib/nas-storage/luks-headers/${pool}"/*.hdr.gz; do
    [[ "$(stat -c '%a' "$hdr")" == "600" ]] || fail "LUKS header backup $hdr has unsafe permissions"
    signature="$(gzip -dc "$hdr" | { head -c 6; cat >/dev/null; } | od -An -tx1 | tr -d ' \n')" || \
      fail "LUKS header backup $hdr could not be decompressed"
    [[ "$signature" == '4c554b53babe' ]] || \
      fail "LUKS header backup $hdr is missing LUKS magic"
    found=$((found + 1))
  done
  shopt -u nullglob
  (( found >= expected_count )) || fail "expected at least $expected_count LUKS header backup(s) for $pool, found $found"
}

verify_doctor_btrfs() {
  local report=/tmp/nas-btrfs-doctor.json status=0
  nas-doctor --json >"$report" || status=$?
  if (( status > 1 )); then
    cat "$report" >&2
    fail "nas-doctor failed or reported a critical finding"
  fi
  jq -e '
    (.checks[] | select(.id == "storage.record") | .status == "ok") and
    (.checks[] | select(.id == "storage.luks-headers") | .status == "ok")
  ' "$report" >/dev/null || {
    cat "$report" >&2
    fail "nas-doctor storage.record or storage.luks-headers did not pass"
  }
}

phase_setup() {
  log "Wait for mixed-size Btrfs test disks ($DISK_A, $DISK_B, $DISK_SPARE)"
  for dev in "$DISK_A" "$DISK_B" "$DISK_SPARE"; do
    for _ in $(seq 1 60); do
      [[ -b "$dev" ]] && break
      sleep 1
    done
    [[ -b "$dev" ]] || fail "test disk did not appear: $dev"
  done

  install -d -m 0700 -o admin -g users /var/lib/nas-test/setup
  printf '%s\n' 'nasadmin-vm-password' >/var/lib/nas-test/setup/nasadmin.password
  chmod 0600 /var/lib/nas-test/setup/nasadmin.password

  log "Verify mixed-size Btrfs preset proposal and refusal of raid5, raid6, and SMR"
  modprobe null_blk nr_devices=1 zoned=1 gb=1 zone_size=64
  udevadm settle
  nas-setup storage-options >/tmp/nas-btrfs-options.json
  jq -e '
    (.backends | index("btrfs") != null) and
    (.algorithmsByBackend.btrfs | index("aes-xts-plain64") != null) and
    (.presets | any(.backend == "btrfs" and .topology == "raid1" and .mixed == true))
  ' /tmp/nas-btrfs-options.json >/dev/null || {
    cat /tmp/nas-btrfs-options.json >&2
    fail "storage-options did not propose a mixed-size Btrfs RAID1 preset"
  }

  btrfs_plan_refused() {
    local reason=$1 topology=$2 errlog=/tmp/nas-btrfs-refused.log
    shift 2
    if jq -cn --arg topology "$topology" \
      '{backend:"btrfs", storage:{createPool:true,devices:$ARGS.positional,topology:$topology,wipeDevices:true}, pool:"tank", algorithm:"aes-xts-plain64"}' \
      --args "$@" | nas-setup create-first-start-plan --config "$PLAN_PATH" >/dev/null 2>"$errlog"; then
      fail "setup accepted invalid Btrfs $topology on $*"
    fi
    grep -qiF "$reason" "$errlog" || { cat "$errlog" >&2; fail "refusal did not mention $reason"; }
    [[ ! -e "$PLAN_PATH" ]] || fail "a refused Btrfs plan was written"
  }
  btrfs_plan_refused "host-managed SMR" single /dev/nullb0
  btrfs_plan_refused "RAID5" raid5 "$DISK_A" "$DISK_B" "$DISK_SPARE"
  btrfs_plan_refused "RAID6" raid6 "$DISK_A" "$DISK_B" "$DISK_SPARE"
  modprobe -r null_blk
  pass "Btrfs presets propose mixed-size RAID1 and refuse raid5, raid6, and SMR disks"

  log "Create and execute encrypted LUKS2 Btrfs RAID1 plan via Advanced setup path"
  wait_active nas-setup-api.service
  jq -cn --arg a "$DISK_A" --arg b "$DISK_B" \
    '{backend:"btrfs", pool:"tank", dataset:"tank/nas", algorithm:"aes-xts-plain64",
      storage:{createPool:true, devices:[$a, $b], topology:"raid1", wipeDevices:true}}' | \
    nas-setup create-first-start-plan --config "$PLAN_PATH" >/tmp/nas-btrfs-plan.json
  local plan_digest
  plan_digest="$(jq -er '.planDigest' /tmp/nas-btrfs-plan.json)"

  make_setup_payload() {
    python3 -c 'import json,sys,pathlib; json.dump({"keepass":sys.stdin.readline().rstrip("\n"), "administrator":{"username":"nasadmin", "name":"NAS Administrator", "email":"nasadmin@nas-test.local", "password":pathlib.Path(sys.argv[1]).read_text().rstrip("\n")}},sys.stdout)' \
      /var/lib/nas-test/setup/nasadmin.password
  }
  make_setup_api_payload() {
    python3 -c 'import json,sys; value=json.load(sys.stdin); value["password"]=value.pop("keepass"); value.update(planDigest=sys.argv[1], devices=[sys.argv[2], sys.argv[3]], allowDestructiveStorage=True, encryptStorage=True); json.dump(value,sys.stdout)' \
      "$1" "$2" "$3"
  }

  local job_submission job_capability job_deadline job_status=pending job_result=""
  job_submission="$(nas_vm_run_with_secret_stdin "$KEEPASS_PASSWORD" make_setup_payload | \
    make_setup_api_payload "$plan_digest" "$DISK_A" "$DISK_B" | \
    curl --fail-with-body --silent --show-error --max-time 60 -H 'Content-Type: application/json' \
      --data-binary @- --unix-socket "$SETUP_SOCK" "$SETUP_API/first-start/run")"
  job_capability="$(jq -er '.capability | select(test("^[0-9a-f]{48}$"))' <<<"$job_submission")"
  job_deadline=$((SECONDS + $(nas_vm_timeout_value encryptedFirstStart)))
  while ((SECONDS < job_deadline)); do
    if job_result="$(printf 'header = "X-NAS-Setup-Capability: %s"\n' "$job_capability" | \
      curl --config - --fail-with-body --silent --show-error --max-time 30 \
        --unix-socket "${SETUP_SOCK%/*}/capability.sock" "$SETUP_API/first-start/job" 2>&1)"; then
      job_status="$(jq -er .status <<<"$job_result")"
      [[ "$job_status" == complete || "$job_status" == failed ]] && break
    fi
    sleep 2
  done
  [[ "$job_status" == complete ]] || { printf '%s\n' "$job_result" >&2; fail "encrypted Btrfs setup failed ($job_status)"; }
  unset job_submission job_capability

  wait_active nas-protected-services.target
  wait_active nas-storage-unlock.service
  wait_active nas-storage-mount-guard.service
  nas-storage mount-check
  [[ "$(findmnt -n -o FSTYPE --mountpoint /tank)" == "btrfs" ]] || fail "/tank is not mounted as btrfs"
  [[ "$(find /dev/mapper -maxdepth 1 -name 'nas-tank-*' | wc -l)" == "2" ]] || fail "expected 2 LUKS2 mappers for tank"
  verify_luks_headers tank 2

  jq -e '
    .backend == "btrfs" and
    .pool == "tank" and
    .volume == "tank/nas" and
    .encryption == "aes-xts-plain64" and
    (.groups[0].disks | length == 2 and all(.luksUuid != ""))
  ' /var/lib/nas-storage/layout.json >/dev/null || {
    cat /var/lib/nas-storage/layout.json >&2
    fail "layout.json does not describe the encrypted Btrfs pool"
  }
  verify_doctor_btrfs
  pass "encrypted LUKS2 Btrfs RAID1 setup, header backups, and recovery record succeeded"
  verify_ciphertext

  log "Verify Btrfs snapshots, freshness check, and old-versions discovery"
  install -d -m 2770 -o copyparty -g copyparty /tank/shares/docs
  printf 'version-one\n' >/tank/shares/docs/sentinel.txt
  chown copyparty:copyparty /tank/shares/docs/sentinel.txt
  sha256sum /tank/shares/docs/sentinel.txt >/var/lib/nas-test/btrfs-sentinel.sha256
  nas-storage snapshot
  nas-storage snapshot-due
  nas-storage check snapshots
  printf 'version-two\n' >/tank/shares/docs/sentinel.txt
  local snap_count
  snap_count="$(find /tank/.snapshots -mindepth 1 -maxdepth 1 -type d | wc -l)"
  (( snap_count >= 2 )) || fail "expected a manual and a scheduled snapshot, found $snap_count"
  wait_active nas-old-versions.service
  runuser -u copyparty -- test -r /tank/.snapshots || fail "nas-old-versions cannot list the snapshots directory"
  local versions_html download_link restored
  local -a versions_request=(
    --fail-with-body --silent --show-error --max-time 30
    --unix-socket /run/nas-old-versions/http.sock
    -H 'Remote-User: nasadmin' -H 'Remote-Groups: application.copyparty.files' -H 'X-Forwarded-For: 192.0.2.33'
  )
  versions_html="$(curl "${versions_request[@]}" --get \
    --data-urlencode 'path=docs/sentinel.txt' 'http://localhost/versions/file')" || {
    printf '%s\n' "$versions_html" >&2
    fail "nas-old-versions did not open the history of sentinel.txt"
  }
  download_link="$(sed -n 's|.*href="\(/versions/download?[^"]*\)".*|\1|p' <<<"$versions_html" |
    sed -n '1s/\&amp;/\&/gp')"
  [[ -n "$download_link" ]] || {
    printf '%s\n' "$versions_html" >&2
    fail "nas-old-versions did not list a downloadable version of sentinel.txt"
  }
  restored="$(curl "${versions_request[@]}" "http://localhost$download_link")" || \
    fail "nas-old-versions could not download the earlier version of sentinel.txt"
  [[ "$restored" == "version-one" ]] || fail "nas-old-versions returned unexpected sentinel contents"
  pass "Btrfs snapshots, freshness check, and /versions/ discovery succeeded"

  log "Verify snapshots and replication of a subvolume below the NAS"
  local replica=/run/nas-btrfs-replica image=/var/lib/nas-test/btrfs-replica.img child copies
  btrfs subvolume create /tank/nas-vm-child >/dev/null
  btrfs subvolume create /tank/nas-vm-child/inner >/dev/null
  printf 'child\n' >/tank/nas-vm-child/data
  printf 'inner\n' >/tank/nas-vm-child/inner/data
  nas-storage snapshot-due
  nas-storage check snapshots
  for child in nas-vm-child nas-vm-child/inner; do
    snap_count="$(find "/tank/$child/.snapshots" -mindepth 2 -maxdepth 2 -name data | wc -l)"
    (( snap_count == 1 )) || fail "expected a scheduled snapshot of $child with its data, found $snap_count"
  done
  truncate -s 1G "$image"
  mkfs.btrfs --quiet "$image"
  install -d -m 0700 "$replica"
  mount -o loop "$image" "$replica"
  nas-storage replicate "$replica"
  printf 'changed\n' >/tank/nas-vm-child/inner/data
  # What an interrupted copy leaves has no UUID of its origin.
  btrfs subvolume create "$replica/nas@nas-vm-child@inner.20260101T000000+0000" >/dev/null
  nas-storage replicate "$replica"
  # The first copy of the day and the newest one stay on the target.
  copies="$(cat "$replica"/nas@nas-vm-child@inner.*/data)"
  [[ "$copies" == $'inner\nchanged' ]] || fail "the replica of the inner subvolume holds: $copies"
  [[ ! -e "$replica/nas@nas-vm-child@inner.20260101T000000+0000" ]] || fail "an interrupted copy stays on the target"
  [[ "$(cat "$replica"/nas@nas-vm-child.*/data)" == $'child\nchild' ]] || fail "the replica misses the child subvolume"
  copies="$(find "$replica" -mindepth 1 -maxdepth 1 -name 'nas.*' | sort | tail -1)"
  [[ "$(cat "$copies/shares/docs/sentinel.txt")" == version-two ]] || fail "the replica misses the NAS itself"
  ! nas-storage replicate /tank/shares 2>/dev/null || fail "the pool of the NAS was accepted as its own replica"
  umount "$replica"
  rm -f -- "$image"
  for child in nas-vm-child/inner nas-vm-child; do
    find "/tank/$child/.snapshots" -mindepth 1 -maxdepth 1 -exec btrfs subvolume delete {} + >/dev/null
    btrfs subvolume delete "/tank/$child/.snapshots" "/tank/$child" >/dev/null
  done
  pass "Btrfs snapshots and replication cover every subvolume"

  log "Verify lock closes LUKS2 devices and unlock restores access"
  retry_on_operation_busy run_as_admin nas-storage lock
  wait_inactive nas-protected-services.target
  ! findmnt --mountpoint /tank >/dev/null 2>&1 || fail "/tank remained mounted after lock"
  [[ "$(find /dev/mapper -maxdepth 1 -name 'nas-tank-*' | wc -l)" == "0" ]] || fail "LUKS2 mappers remained open after lock"
  activate_secrets
  wait_active nas-protected-services.target
  nas-storage mount-check
  [[ "$(cat /tank/shares/docs/sentinel.txt)" == "version-two" ]] || fail "sentinel data lost across lock/unlock"
  pass "encrypted Btrfs lock and unlock succeeded"
}

# Look for a new file on every raw disk of the pool and on the system disk. The
# opened LUKS2 devices are the control: there the file has to be readable.
verify_ciphertext() {
  local scan=/var/lib/nas-test/repo/tests/vm/ciphertext.py
  local -a raw opened
  mapfile -t raw < <(lsblk --nodeps --noheadings --paths --output NAME,TYPE | awk '$2 == "disk" && $1 !~ "/(zram|ram|loop)" { print $1 }')
  mapfile -t opened < <(find /dev/mapper -maxdepth 1 -name 'nas-tank-*')
  ((${#raw[@]} >= 3 && ${#opened[@]} >= 1)) || fail "the scan does not see the disks: ${raw[*]} ${opened[*]}"
  python3 "$scan" plant /tank/shares /run/nas-vm-ciphertext
  sync --file-system /tank
  echo 3 >/proc/sys/vm/drop_caches
  python3 "$scan" scan present /run/nas-vm-ciphertext "${opened[@]}" || fail "the scan misses readable data, so it proves nothing"
  python3 "$scan" scan absent /run/nas-vm-ciphertext --key /run/nas-secrets/storage/key "${raw[@]}" ||
    fail "a disk holds data, a file name or the key of the encrypted storage in the clear"
  rm -f -- /tank/shares/nas-ciphertext-* /run/nas-vm-ciphertext
  pass "the disks hold the user's data, its file name and the storage key only encrypted"
}

phase_post_reboot() {
  log "Verify machine booted locked with closed LUKS2 devices"
  ! findmnt --mountpoint /tank >/dev/null 2>&1 || fail "/tank mounted automatically at boot while locked"
  [[ "$(find /dev/mapper -maxdepth 1 -name 'nas-tank-*' | wc -l)" == "0" ]] || fail "LUKS2 mappers opened at boot while locked"
  ! systemctl is-active --quiet nas-protected-services.target || fail "protected services active before post-reboot unlock"

  log "Unlock encrypted Btrfs pool after reboot"
  activate_secrets
  wait_active nas-protected-services.target
  wait_active nas-storage-unlock.service
  wait_active nas-storage-mount-guard.service
  nas-storage mount-check
  [[ "$(cat /tank/shares/docs/sentinel.txt)" == "version-two" ]] || fail "sentinel data missing after reboot"
  verify_luks_headers tank 2
  verify_doctor_btrfs
  pass "encrypted Btrfs pool unlocked cleanly after reboot"
}

phase_degraded_replace() {
  log "Exercise degraded read-only mount on 2-disk RAID1 and encrypted disk replacement"
  # Restore sentinel to version-one checksum target so we can verify integrity after replace.
  printf 'version-one\n' >/tank/shares/docs/sentinel.txt
  sync

  retry_on_operation_busy run_as_admin nas-storage lock
  wait_inactive nas-protected-services.target

  # Simulate disk B loss by wiping its LUKS header signatures so only disk A is discoverable.
  wipefs --all -- "$DISK_B"
  udevadm settle

  # Unlocking a 2-disk RAID1 pool with 1 disk missing must mount degraded,ro (never rw).
  activate_secrets
  wait_active nas-storage-unlock.service
  local opts
  opts="$(findmnt -n -o OPTIONS --mountpoint /tank)"
  grep -Eq '(^|,)ro(,|$)' <<<"$opts" || fail "2-disk Btrfs RAID1 missing a disk did not mount read-only: $opts"
  pass "2-disk encrypted Btrfs RAID1 with a missing disk mounted degraded,ro"

  # Replace the missing disk with DISK_SPARE via nas-cockpit-api disks-review/disks-change.
  local overview missing_id spare_by_id review_out change_req
  overview="$(nas-cockpit-api disks)"
  missing_id="$(jq -er '.pools[] | select(.name == "tank") | .groups[0].members[] | select(.state != "ONLINE") | .id' <<<"$overview")"
  spare_by_id="$(jq -er '.unused[] | select((.path | startswith("/dev/disk/by-id/")) and (.path | contains("nas-btrfs-spare")) and ((.refusal // "") == "")) | .path' <<<"$overview" | head -n 1)"
  [[ -n "$spare_by_id" ]] || fail "no spare disk found in nas-cockpit-api disks"

  review_out="$(jq -cn --arg member "$missing_id" --arg disk "$spare_by_id" \
    '{request:{pool:"tank", action:"replace", member:$member, disks:[$disk]}}' | nas-cockpit-api disks-review)"
  change_req="$(jq -cn --arg member "$missing_id" --arg disk "$spare_by_id" --argjson rev "$review_out" \
    '{request:{pool:"tank", action:"replace", member:$member, disks:[$disk], reviewed:$rev.reviewed, confirmed:[$rev.erases[].name]}}')"
  printf '%s\n' "$change_req" | nas-cockpit-api disks-change

  opts="$(findmnt -n -o OPTIONS --mountpoint /tank)"
  grep -Eq '(^|,)rw(,|$)' <<<"$opts" || fail "pool did not return to rw after disk replacement: $opts"
  local df_out
  df_out="$(btrfs filesystem df /tank)"
  ! grep -Eiq '^(Data|Metadata|System),[[:space:]]+single:' <<<"$df_out" ||
    fail "single chunks remain after disk replacement rebalance"
  sha256sum -c /var/lib/nas-test/btrfs-sentinel.sha256 || fail "sentinel checksum failed after encrypted disk replacement"
  systemctl start nas-storage-record.service
  verify_luks_headers tank 2
  verify_doctor_btrfs
  pass "encrypted LUKS2 Btrfs disk replacement, header backup, and single-chunk rebalance succeeded"
  verify_ciphertext
}

case "$PHASE" in
  setup)
    phase_setup
    ;;
  post-reboot)
    phase_post_reboot
    ;;
  degraded-replace)
    phase_degraded_replace
    ;;
  all)
    phase_setup
    phase_degraded_replace
    ;;
  *)
    fail "unknown phase: $PHASE"
    ;;
esac
