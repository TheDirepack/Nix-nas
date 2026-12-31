#!/usr/bin/env bash
# The backups of Hangar, through the files and units that its page writes.
# usage: hangar.sh page|set-up|back-up|buddy|slow|buddy-failed|locked|stopped|recovered
#
# NAS_HANGAR_FIXTURE holds the output of hangar-fixture.cjs. NAS_HANGAR_RESULT is
# what a complete run records; a system without the whole appliance has no
# control state and gets "hook-failed".
set -Eeuo pipefail

fixture=${NAS_HANGAR_FIXTURE:-/etc/nas-test/hangar}
expected=${NAS_HANGAR_RESULT:-ok}
repos=/etc/hangar/repos
units=/etc/hangar/units
wants=$units/nas-protected-services.target.wants
tree=/run/nas-backup/tree
work=/var/lib/nas-test/hangar
main=/tank/vm-hangar/main
export RCLONE_CONFIG=/root/.config/rclone/rclone.conf
umask 077

fail() { printf 'hangar: %s\n' "$*" >&2; exit 1; }
trap 'printf "hangar: line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

wait_until() {
  local text=$1 deadline=$((SECONDS + 300))
  shift
  until "$@"; do
    (( SECONDS < deadline )) || fail "$text"
    sleep 1
  done
}
property() { systemctl show --property="$2" --value "$1"; }
finished() { [[ "$(property "$1" ActiveState)" == inactive || "$(property "$1" ActiveState)" == failed ]]; }
state() { jq -er "$2" "/var/lib/hangar/state/$1.json"; }
# Cockpit writes a new file under this kind of name and renames it.
page_writes() {
  local temporary="${1%/*}/.${1##*/}-vmwrites"
  cat >"$temporary"
  mv -f "$temporary" "$1"
}
repository() { restic --no-cache -r "$1" --password-file "$repos/$2.key" "${@:3}"; }
serve_offsite() {
  # systemd logs the command line of a transient unit, so no password there.
  systemctl is-active --quiet vm-offsite.service || RCLONE_PASS=$(cat "$work/offsite-pass") systemd-run --quiet --collect \
    --unit=vm-offsite --setenv=RCLONE_PASS "$(command -v rclone)" serve webdav --addr 127.0.0.1:18081 --user vm /tank/vm-hangar/offsite
  wait_until "the second place does not answer" curl --silent --output /dev/null http://127.0.0.1:18081/
}
# This NAS as its own buddy: both sides of Buddy Backup, over a real connection.
buddies=/etc/hangar/buddy
buddy_place=/tank/vm-hangar/buddies
buddy_address=127.0.0.9
buddy() {
  local helper
  helper=$(systemctl show --property=ExecStart --value nas-buddy-backup.service | sed -n 's/^{ path=\([^ ;]*\).*/\1/p')
  "$helper" "$@"
}
buddy_listens() { [[ -n "$(ss -Hltn "sport = :28420")" ]]; }
buddy_restic() {
  local file
  file="$repos/$(<"$work/buddy-id").json"
  RESTIC_REST_USERNAME=$(jq -r .restUser "$file") RESTIC_REST_PASSWORD=$(jq -r .restPassword "$file") \
    RESTIC_CACERT=$(jq -r .caCertFile "$file") restic --no-cache -r "$(jq -r '"rest:" + .url' "$file")" \
    --password-file "$work/main-password" "$@"
}
# No output of a job may hold a password.
no_secret_leaked() {
  local writers
  writers=$(journalctl -b --no-pager -o short | grep -F -f "$work/passwords" | awk '{ print $5 }' | sort -u || true)
  [[ -z "$writers" ]] || fail "a password is in the journal, written by $writers"
  ! grep -rqF -f "$work/passwords" /etc/hangar/jobs "$units" /var/lib/hangar /run/nas-control 2>/dev/null ||
    fail "a password is in a plain file"
}
expect_row() {
  local id=$1 text=$2 status
  status=$(nas-backup-status status)
  jq -e --arg id "$id" --arg text "$text" \
    'any(.rows[]; .id == $id and .state == "attention" and (.detail | contains($text)))' <<<"$status" >/dev/null ||
    { printf '%s\n' "$status" >&2; fail "the row $id does not say: $text"; }
}

case "${1:?missing step}" in
page)
  # After tests/browser/hangar.py.
  [[ -s "$repos/browser.key" && -s "$repos/browser.json" ]] || fail "the page did not store the repository"
  nas-backup-status jobs | grep -Fx nas >/dev/null || fail "the page did not enable the ready job"
  for name in nas browser; do
    systemctl is-active --quiet "hangar-backup@$name.timer" || fail "the page did not start the timer of the job $name"
  done
  systemctl start hangar-backup@browser.service || {
    journalctl --no-pager -b -u hangar-backup@browser.service >&2
    fail "the job of the page fails"
  }
  repository /tank/vm-hangar/browser browser dump latest /etc/machine-id | cmp /etc/machine-id -
  systemctl stop hangar-backup@nas.timer hangar-backup@browser.timer
  rm -rf "$wants" "$units"/hangar-backup@* /etc/hangar/jobs/*.json "$repos"/browser.* /tank/vm-hangar/browser
  systemctl daemon-reload
  systemd-tmpfiles --create --prefix=/etc/hangar/jobs
  ;;
set-up)
  [[ "$(findmnt -n -o FSTYPE --mountpoint "$repos" | tail -n 1)" == fuse* ]] || fail "$repos does not show the secrets"
  expect_row repository "No enabled job"
  install -d -m 0700 "$work" /tank/vm-hangar/offsite
  for name in main offsite; do
    printf 'vm-%s-%s' "$name" "$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')" >"$work/$name-password"
  done
  od -An -N12 -tx1 /dev/urandom | tr -d ' \n' >"$work/offsite-pass"
  for file in "$work"/*-pass*; do cat "$file"; echo; done >"$work/passwords"
  serve_offsite
  rclone config create --non-interactive --obscure offsite webdav \
    url=http://127.0.0.1:18081 vendor=other user=vm pass="$(cat "$work/offsite-pass")" >/dev/null
  for name in main offsite; do
    page_writes "$repos/$name.json" <"$fixture/repos/$name.json"
    page_writes "$repos/$name.key" <"$work/$name-password"
  done
  [[ "$(stat -c %a:%U "$repos/main.key")" == 600:root ]] || fail "a password is readable for others"
  ! runuser -u nobody -- cat "$repos/main.key" 2>/dev/null || fail "another account can read a password"
  repository "$main" main init
  repository rclone:offsite:nas offsite init
  install -d -m 0755 "$wants"
  for name in nas offsite; do
    install -m 0644 "$fixture/jobs/$name.json" "/etc/hangar/jobs/$name.json"
    install -m 0644 "$fixture/units/hangar-backup@$name".* "$units/"
    # The jobs are daily. A run at midnight would hold the data of an application that
    # another test removes, or meet a lock of the NAS.
    sed -i 's/^OnCalendar=.*/OnCalendar=*-06-15 12:00/' "$units/hangar-backup@$name.timer"
    grep -qx 'OnCalendar=\*-06-15 12:00' "$units/hangar-backup@$name.timer" || fail "the timer of the job $name has another form"
    ln -sfn "../hangar-backup@$name.timer" "$wants/hangar-backup@$name.timer"
  done
  systemctl daemon-reload
  for name in nas offsite; do
    [[ "$(property "hangar-backup@$name.timer" WantedBy)" == nas-protected-services.target ]] || fail "the page would show the job $name as disabled"
    systemctl start "hangar-backup@$name.timer"
  done
  nas-backup-status jobs | diff - <(printf '%s\n' nas offsite) || fail "the jobs of the NAS are not known"
  ;;
back-up)
  # Both want the prepared data, so one waits for the other.
  systemctl start --no-block hangar-backup@nas.service hangar-backup@offsite.service
  sleep 2
  for name in nas offsite; do
    wait_until "the job $name does not end" finished "hangar-backup@$name.service"
    [[ "$(state "$name" .status)" == "$expected" ]] || {
      journalctl --no-pager -b -u "hangar-backup@$name.service" -u nas-backup-tree.service >&2 || true
      fail "the job $name ended with $(state "$name" .status)"
    }
  done
  wait_until "the prepared data remains" test ! -e "$tree/etc"
  wait_until "the preparation still runs" finished nas-backup-tree.service
  [[ ! -e /var/lib/nas-backup/staging ]] || fail "plain copies of the databases remain"
  ! zfs list -H -t snapshot -o name 2>/dev/null | grep -F '@nas-v2-restic-' || fail "a snapshot of the backup remains"
  rm -rf "$work/restored"
  repository "$main" main restore "latest:$tree" --target "$work/restored" \
    --include /etc/machine-id --include /var/lib/nas-backup/staging
  cmp /etc/machine-id "$work/restored/etc/machine-id"
  pg_restore --list "$work/restored/var/lib/nas-backup/staging/authentik-database/database.pgdump" >/dev/null
  repository rclone:offsite:nas offsite dump "latest:$tree" /etc/machine-id | cmp /etc/machine-id -
  [[ "$expected" != ok ]] || {
    systemctl start nas-backup-restore-verify.service || {
      journalctl --no-pager -b -u nas-backup-restore-verify.service >&2 || true
      fail "the backups cannot be verified"
    }
    [[ ! -e /var/lib/nas-backup/restore-verify ]] || fail "the check left the restored files behind"
    nas-backup-status status >"$work/status.json"
    jq -e '.lastRestoreVerification.result == "success"' "$work/status.json" >/dev/null || fail "the check is not recorded"
  }
  # A wrong and a missing password.
  page_writes "$repos/offsite.key" <<<"not the password"
  ! systemctl start hangar-backup@offsite.service || fail "a backup ran with a wrong password"
  expect_row last-backup "password of the repository in Hangar is wrong"
  rm "$repos/offsite.key"
  ! systemctl start hangar-backup@offsite.service 2>/dev/null || fail "a backup ran without a password"
  expect_row repository "password of the repository offsite is missing"
  page_writes "$repos/offsite.key" <"$work/offsite-password"
  # A good run ends the report of the failed one.
  systemctl start hangar-backup@offsite.service || [[ "$expected" != ok ]] || fail "the job offsite fails with its password back"
  [[ "$(state offsite .status)" == "$expected" ]] || fail "the job offsite ended with $(state offsite .status)"
  wait_until "the preparation still runs" finished nas-backup-tree.service
  no_secret_leaked
  ;;
buddy)
  # Nothing exists before somebody wants it.
  systemctl is-active --quiet nas-buddy-backup.service || fail "Buddy Backup is not ready"
  ! buddy_listens || fail "Buddy Backup listens without a buddy"
  [[ "$(buddy status | jq -c '[.enabled, .server, .partners]')" == '[true,true,[]]' ]] || fail "unexpected: $(buddy status)"
  install -d -m 0755 "$buddy_place"
  jq -n --arg place "$buddy_place" --arg address "$buddy_address" \
    '{place: $place, spaceBytes: 1073741824, addresses: [$address]}' | buddy set-up
  [[ "$(findmnt -n -o FSTYPE --mountpoint "$buddies" | tail -n 1)" == fuse* && -s "$buddies/_host.json" ]] ||
    fail "the settings of Buddy Backup are not in the vault"
  # Pair: the digits that both sides show have to be the same.
  jq -n '{name: "VM buddy"}' | buddy invite | jq '{code}' | buddy join >"$work/join.json"
  [[ "$(buddy invitation | jq -r .digits)" == "$(jq -r .digits "$work/join.json")" ]] || fail "the two sides show different digits"
  jq '{digits}' "$work/join.json" | buddy accept >/dev/null
  buddy joined >"$work/joined.json"
  jq -er .repo.id "$work/joined.json" >"$work/buddy-id"
  jq .repo "$work/joined.json" | page_writes "$repos/$(cat "$work/buddy-id").json"
  page_writes "$repos/$(cat "$work/buddy-id").key" <"$work/main-password"
  jq -r .repo.restPassword "$work/joined.json" >>"$work/passwords"
  rm "$work/joined.json" "$work/join.json"
  buddy_listens || fail "nobody listens for the buddy"
  # Open on the VPNs, and on no other network.
  for zone in $(firewall-cmd --get-active-zones | awk '/^[^[:space:]]/ { print $1 }'); do
    ports=$(firewall-cmd --zone="$zone" --list-ports)
    if [[ "$zone" == nas-net* ]]; then
      [[ " $ports " == *" 28420/tcp "* ]] || fail "the VPN zone $zone does not let buddies in: $ports"
    else
      [[ " $ports " != *" 28420/tcp "* ]] || fail "the zone $zone lets buddies in"
    fi
  done
  buddy_restic init
  buddy_restic backup /etc/machine-id
  buddy_restic dump latest /etc/machine-id | cmp /etc/machine-id -
  ! grep -rqF -f /etc/machine-id "$buddy_place" || fail "the buddy can read the data"
  [[ "$(curl --silent --insecure --output /dev/null --write-out '%{http_code}' --user nobody:wrong "https://$buddy_address:28420/")" == 401 ]] ||
    fail "a stranger gets an answer"
  # A sender that was taken over removes everything. The files are still held.
  buddy arrived
  held=$(find "$buddy_place/hangar-buddy/held" -path '*/data/*' -type f | wc -l)
  ((held > 0)) || fail "nothing was put aside"
  buddy_restic forget --prune latest
  buddy arrived
  (($(find "$buddy_place/hangar-buddy/held" -path '*/data/*' -type f | wc -l) >= held)) || fail "a sender can remove what is held"
  buddy_restic backup /etc/machine-id
  # Without the place a start fails with an alert, and the timer still tries again.
  systemctl stop nas-buddy-backup.service
  mv "$buddy_place/hangar-buddy" "$buddy_place/unplugged"
  ! systemctl start nas-buddy-backup.service 2>/dev/null || fail "a buddy without a place counts as a success"
  systemctl is-active --quiet hangar-buddy-watch.timer || fail "nothing tries Buddy Backup again"
  mv "$buddy_place/unplugged" "$buddy_place/hangar-buddy"
  systemctl restart nas-buddy-backup.service
  buddy_restic dump latest /etc/machine-id | cmp /etc/machine-id - || fail "the buddy is not back"
  no_secret_leaked
  ;;
slow)
  # A job that waits in its preparation until the NAS is locked.
  jq '.hooks.pre = "/run/current-system/sw/bin/nas-backup-tree prepare && sleep 600"' "$fixture/jobs/nas.json" >/etc/hangar/jobs/nas.json
  systemctl start --no-block hangar-backup@nas.service
  wait_until "the job does not prepare its data" test -e "$tree/etc/machine-id"
  ;;
buddy-failed)
  # The lock comes while the start of Buddy Backup has failed: another program has its port.
  systemctl stop nas-buddy-backup.service
  systemd-run --quiet --collect --unit=vm-port-taken "$(command -v python3)" -m http.server --bind "$buddy_address" 28420
  wait_until "the port of Buddy Backup is not taken" buddy_listens
  ! systemctl start nas-buddy-backup.service 2>/dev/null || fail "Buddy Backup starts without its port"
  [[ "$(property nas-buddy-backup.service ActiveState)" == failed ]] || fail "a failed start of Buddy Backup is not a failure"
  systemctl is-active --quiet hangar-buddy-watch.timer || fail "nothing tries Buddy Backup again"
  ;;
locked)
  # ExecStop of the failed service never ran, and still nothing may be left.
  running=$(systemctl list-units --all --plain --no-legend --state=active,activating,reloading,deactivating 'hangar-buddy-*')
  [[ -z "$running" ]] || fail "units of Buddy Backup run while the NAS is locked: $running"
  ! systemctl is-active --quiet vm-port-taken.service || systemctl stop vm-port-taken.service
  for directory in "$repos" /root/.config/rclone "$buddies"; do
    [[ -z "$(ls -A "$directory")" ]] || fail "$directory shows secrets while the NAS is locked"
    ! touch "$directory/main.key" 2>/dev/null || fail "$directory takes a file while the NAS is locked"
  done
  for name in nas offsite; do
    finished "hangar-backup@$name.service" || fail "the job $name runs while the NAS is locked"
    ! systemctl is-active --quiet "hangar-backup@$name.timer" || fail "a timer waits while the NAS is locked"
    ! systemctl start "hangar-backup@$name.service" 2>/dev/null || fail "the job $name started while the NAS is locked"
  done
  ! systemctl is-active --quiet nas-protected-services.target || fail "a backup unlocked the NAS"
  ! buddy_listens || fail "the NAS accepts backups of others while it is locked"
  [[ ! -e "$tree/etc" ]] || fail "the prepared data is readable while the NAS is locked"
  ;;
stopped)
  # After slow and locked: the lock ended the job.
  [[ "$(property hangar-backup@nas.service Result)" == success ]] || fail "a job that the lock stopped counts as a failure"
  [[ "$(state nas .kind)" == CANCELLED ]] || fail "the stopped run is recorded as $(state nas .kind)"
  ;;
recovered)
  wait_until "the secrets do not come back" test -s "$repos/main.key"
  cmp "$work/main-password" "$repos/main.key"
  rclone listremotes | grep -Fx offsite: >/dev/null || fail "the remote is gone"
  install -m 0644 "$fixture/jobs/nas.json" /etc/hangar/jobs/nas.json
  serve_offsite
  for name in nas offsite; do
    systemctl is-active --quiet "hangar-backup@$name.timer" || fail "the timer of the job $name does not wait"
    systemctl start "hangar-backup@$name.service" || [[ "$expected" != ok ]] || fail "the job $name fails after the unlock"
    [[ "$(state "$name" .status)" == "$expected" ]] || fail "the job $name ended with $(state "$name" .status)"
  done
  [[ -z "$(repository "$main" main list locks --no-lock)" ]] || fail "a stopped job left its lock"
  if [[ -s "$work/buddy-id" ]]; then
    wait_until "Buddy Backup does not start after the unlock" systemctl is-active --quiet nas-buddy-backup.service
    wait_until "the NAS does not listen for its buddy after the unlock" buddy_listens
    buddy_restic dump latest /etc/machine-id | cmp /etc/machine-id - || fail "the backup at the buddy is lost"
  fi
  no_secret_leaked
  ;;
*) fail "unknown step $1" ;;
esac
printf 'hangar: %s passed\n' "$1"
