#!/usr/bin/env bash
# Exercise the cloud sync tasks of vm-common.nix against an rclone server on
# loopback. "prepare" starts it and prints the configuration for the vault;
# "check" runs after the configuration was stored and activated.
set -Eeuo pipefail

root=/tank/shares/vm-cloud
server=/var/lib/nas-test/cloud
config=/run/nas-vm-cloud.conf

fail() {
  printf 'cloud sync: %s\n' "$*" >&2
  journalctl --no-pager --boot --lines=80 --unit='nas-cloud-sync-*' >&2 || true
  exit 1
}

serve() {
  systemctl stop nas-vm-cloud.service 2>/dev/null || true
  systemd-run --quiet --collect --unit=nas-vm-cloud "$(command -v rclone)" serve webdav \
    --config /dev/null --addr 127.0.0.1:18099 --user vm --pass vm-cloud "$@" "$server"
  local deadline=$((SECONDS + 60))
  until curl --silent --output /dev/null http://127.0.0.1:18099/; do
    ((SECONDS < deadline)) || fail "the test server did not start"
    sleep 1
  done
}

# The test starts a task more often than the start limit of systemd permits.
start() {
  systemctl reset-failed "nas-cloud-sync-$1.service" 2>/dev/null || true
  systemctl start "nas-cloud-sync-$1.service"
}
# succeeds TASK, refuses STATUS TASK
succeeds() { start "$1" || fail "task $1 failed"; }
refuses() {
  ! start "$2" 2>/dev/null || fail "task $2 ran: $3"
  local status
  status="$(systemctl show --property=ExecMainStatus --value "nas-cloud-sync-$2.service")"
  [[ "$status" == "$1" ]] || fail "$3: status $status instead of $1"
}

put() {
  printf '%s\n' "$2" >"$root/$1"
  chown copyparty:copyparty "$root/$1"
  chmod 0660 "$root/$1"
}
remote_files() { rclone --config "$config" lsf --recursive --files-only "$1" | sort | paste --serial --delimiters=' '; }
finding() { nas-doctor --json | jq --raw-output '.checks[] | select(.id == "services.cloud-sync") | "\(.status) \(.detail)"'; }

case "${1:-}" in
  prepare)
    install -d -m 2770 -o copyparty -g copyparty "$root" "$root"/{push,pull,mirror}
    install -d -m 0700 "$server"
    serve
    install -m 0600 /dev/null "$config"
    printf '%s\n' '[cloud]' 'type = webdav' 'url = http://127.0.0.1:18099' 'vendor = other' 'user = vm' \
      "pass = $(rclone obscure vm-cloud)" \
      '[secret]' 'type = crypt' 'remote = cloud:encrypted' "password = $(rclone obscure vm-crypt)" >"$config"
    put push/song first
    refuses 21 push "a task ran without a configuration"
    base64 --wrap=0 "$config"
    ;;
  check)
    ln -s /etc/hostname "$root/push/outside"
    succeeds push
    [[ "$(remote_files cloud:shared)" == song ]] || fail "push stored: $(remote_files cloud:shared)"
    rm "$root/push/song"
    succeeds push
    [[ "$(remote_files cloud:shared)" == song ]] || fail "a push deleted a file"

    put pull/own local
    succeeds pull
    grep --quiet --line-regexp first "$root/pull/song" || fail "the pull did not bring the file"
    [[ "$(stat --format=%U:%G:%a "$root/pull/song")" == copyparty:copyparty:660 ]] || fail "a pulled file has another owner than CopyParty"
    [[ -e "$root/pull/own" ]] || fail "a pull deleted a file"

    for file in one two three four; do put "mirror/$file" "plain-$file"; done
    succeeds mirror
    [[ "$(remote_files secret:mirror)" == "four one three two" ]] || fail "the mirror stored: $(remote_files secret:mirror)"
    ! grep --recursive --quiet plain- "$server/encrypted" || fail "the crypt remote holds plain text"
    [[ -z "$(find "$server/encrypted" -name '*mirror*' -o -name one)" ]] || fail "the crypt remote holds plain names"
    rm "$root/mirror/one"
    succeeds mirror
    [[ "$(remote_files secret:mirror)" == "four three two" ]] || fail "the mirror did not delete one file"

    rm "$root"/mirror/{two,three}
    refuses 27 mirror "a mirror exceeded the limit"
    rm "$root/mirror/four"
    refuses 25 mirror "a mirror of an empty folder ran"
    [[ "$(remote_files secret:mirror)" == "four three two" ]] || fail "a refused mirror deleted files"
    [[ "$(finding)" == "critical "*"mirror: the last run was refused"*"The folder is empty"* ]] || fail "nas-doctor reports: $(finding)"
    if systemctl cat nas-health-alert@.service >/dev/null 2>&1; then
      [[ "$(systemctl show --property=ExecMainStartTimestampMonotonic --value nas-health-alert@nas-cloud-sync-mirror.service.service)" != 0 ]] ||
        fail "a refused task sent no alert"
    fi

    mount -t tmpfs tmpfs "$root/mirror"
    refuses 23 mirror "a mirror ran on another file system"
    umount "$root/mirror"
    mv "$root/pull" "$root/moved"
    ln -s moved "$root/pull"
    refuses 22 pull "a link led to the folder"
    rm "$root/pull"
    mv "$root/moved" "$root/pull"
    succeeds pull

    for file in two three four; do put "mirror/$file" "plain-$file"; done
    succeeds mirror
    [[ "$(finding)" == "ok "* ]] || fail "nas-doctor reports: $(finding)"

    # A stop is no failure and keeps the last result.
    dd if=/dev/urandom of="$root/push/large" bs=1M count=20 status=none
    chown copyparty:copyparty "$root/push/large"
    serve --bwlimit 64k
    systemctl start --no-block nas-cloud-sync-push.service
    deadline=$((SECONDS + 60))
    until pgrep --full 'rclone copy' >/dev/null; do
      ((SECONDS < deadline)) || fail "the slow push did not start"
      sleep 1
    done
    systemctl stop nas-cloud-sync-push.service
    [[ "$(systemctl show --property=Result --value nas-cloud-sync-push.service)" == success ]] || fail "a stop counts as a failure"
    ! pgrep --full 'rclone copy' >/dev/null || fail "rclone still runs after the stop"
    [[ "$(finding)" == "ok "* ]] || fail "nas-doctor after the stop: $(finding)"

    systemctl stop nas-vm-cloud.service
    rm -rf "$root" "$server" "$config"
    ;;
  *)
    fail "usage: cloud-sync.sh prepare|check"
    ;;
esac
