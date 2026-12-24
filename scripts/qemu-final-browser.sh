#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
# shellcheck source=scripts/lib/nas-qemu-process.sh
source "$ROOT/scripts/lib/nas-qemu-process.sh"
DEFAULT_CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/nixos-nas-qemu"
CACHE_DIR="${NAS_QEMU_CACHE_DIR:-$DEFAULT_CACHE_DIR}"
STATE_DIR="${NAS_QEMU_STATE_DIR:-$CACHE_DIR/state}"
SSH_PORT="${NAS_QEMU_SSH_PORT:-2222}"
HTTP_PORT="${NAS_QEMU_HTTP_PORT:-8088}"
HTTPS_PORT="${NAS_QEMU_HTTPS_PORT:-8443}"
HOST_BIND_ADDRESS="${NAS_QEMU_HOST_BIND_ADDRESS:-127.0.0.1}"
MEMORY_MIB="${NAS_QEMU_MEMORY_MIB:-10240}"
CPUS="${NAS_QEMU_CPUS:-4}"
TEST_USER="${NAS_VM_TEST_USER:-nasadmin}"
TEST_PASSWORD="${NAS_VM_TEST_PASSWORD:-nasadmin-vm-password}"
OS_DISK="$STATE_DIR/nixos-nas-os.qcow2"
INSTALLED_DATA_DISK="$STATE_DIR/nixos-nas-zfs.qcow2"
SSH_KEY="$STATE_DIR/installer-admin-ed25519"
OVERLAY="$STATE_DIR/browser-os-overlay.qcow2"
DATA_DISK="$STATE_DIR/browser-data.qcow2"
PIDFILE="$STATE_DIR/browser-qemu.pid"

log() { printf '\n==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "required command is missing: $1"; }

validate_host_bind_address() {
  local first second third fourth extra octet
  IFS=. read -r first second third fourth extra <<<"$HOST_BIND_ADDRESS"
  [[ -n "$first" && -n "$second" && -n "$third" && -n "$fourth" && -z "$extra" ]] ||
    die "NAS_QEMU_HOST_BIND_ADDRESS must be an IPv4 address: $HOST_BIND_ADDRESS"
  for octet in "$first" "$second" "$third" "$fourth"; do
    if ! [[ "$octet" =~ ^[0-9]{1,3}$ ]] || ! ((10#$octet <= 255)); then
      die "NAS_QEMU_HOST_BIND_ADDRESS must be an IPv4 address: $HOST_BIND_ADDRESS"
    fi
  done
  # Clients and probes connect to this same concrete address.
  [[ "$HOST_BIND_ADDRESS" != "0.0.0.0" ]] ||
    die "NAS_QEMU_HOST_BIND_ADDRESS must be a concrete address, not 0.0.0.0"
}

validate_host_bind_address

for cmd in qemu-system-x86_64 qemu-img ssh curl python3 realpath readlink timeout npm; do need "$cmd"; done
validate_state_path() {
  local cache_resolved state_resolved
  [[ -n "$CACHE_DIR" ]] || die "NAS_QEMU_CACHE_DIR must not be empty"
  cache_resolved="$(realpath -m -- "$CACHE_DIR")" || die "cannot resolve QEMU cache path: $CACHE_DIR"
  state_resolved="$(realpath -m -- "$STATE_DIR")" || die "cannot resolve QEMU state path: $STATE_DIR"
  case "$cache_resolved" in
    /|"$ROOT"|"$ROOT"/*|"$HOME") die "refusing to use an unsafe QEMU cache path: $CACHE_DIR" ;;
  esac
  case "$state_resolved" in
    "$cache_resolved"/*) ;;
    *) die "QEMU state path must be below the cache path: $STATE_DIR" ;;
  esac
  [[ "$state_resolved" != "$cache_resolved" ]] || die "QEMU state path must not equal the cache path"
  [[ ! -L "$CACHE_DIR" && ! -L "$STATE_DIR" ]] || die "QEMU cache and state paths must not be symlinks"
}

validate_state_path
[[ "$TEST_USER" =~ ^[a-z_][a-z0-9_-]{0,30}$ ]] || die "invalid NAS_VM_TEST_USER"
[[ -s "$OS_DISK" ]] || die "installed VM disk is missing; run qemu-test.sh installer first"
[[ -s "$INSTALLED_DATA_DISK" ]] || die "installed data disk is missing; run qemu-test.sh installer first"
[[ -s "$SSH_KEY" ]] || die "installer SSH key is missing; run qemu-test.sh installer first"
# The overlays are only consistent while nobody writes the installed disks.
nas_qemu_acquire_shared_state_lock "${CACHE_DIR}.shared-qemu.lock" ||
  die "cannot run browser checks while another operation owns shared QEMU state"

evidence_root="$(realpath -m -- "${NAS_FINAL_VM_EVIDENCE_DIR:-$CACHE_DIR/evidence}")"
case "$evidence_root" in
  "$ROOT"|"$ROOT"/*) die "final-VM evidence path must be outside the checkout" ;;
esac
umask 077
mkdir -p -- "$evidence_root"
EVIDENCE_DIR="$(mktemp -d "$evidence_root/browser.XXXXXX")"
BOOT_LOG="$EVIDENCE_DIR/browser-console.log"
if [[ -f "$STATE_DIR/installed-console.log" ]]; then
  cp -- "$STATE_DIR/installed-console.log" "$EVIDENCE_DIR/installed-console.log"
fi
log "Retaining final-VM evidence in $EVIDENCE_DIR"

cleanup() {
  if [[ -n "${ssh_control_dir:-}" ]]; then
    ssh -S "$ssh_control_dir/control" -O exit -p "$SSH_PORT" admin@"${HOST_BIND_ADDRESS:-127.0.0.1}" >/dev/null 2>&1 || true
    rm -f -- "$ssh_control_dir/control"
    rm -f -- "$ssh_control_dir/reconcile-readback"
    rmdir -- "$ssh_control_dir"
    ssh_control_dir=""
  fi
  nas_qemu_stop_pidfile "$PIDFILE" 20 ||
    die "refusing to clean up a pidfile owned by a non-QEMU process: $PIDFILE"
  rm -f "$PIDFILE" "$OVERLAY" "$DATA_DISK"
}

collect_guest_diagnostics() {
  timeout --foreground --signal=TERM --kill-after=5s 30s \
    ssh "${ssh_args[@]}" admin@"${HOST_BIND_ADDRESS:-127.0.0.1}" 'sudo -n bash -s' <<'GUEST_DIAGNOSTICS'
set -uo pipefail
result=0
record() {
  local label=$1 status
  shift
  printf '\n==> %s\n' "$label"
  "$@"
  status=$?
  printf 'exit\t%s\t%s\n' "$label" "$status"
  if ((status != 0)); then result=$status; fi
}
record managed-apply-state systemctl show nas-managed-services-reconcile.service nas-v2-apply-failed.service \
  -p ActiveState -p SubState -p Result -p MainPID -p ExecMainStatus
record managed-apply-journal journalctl -b --no-pager -n 2000 -o short-iso-precise \
  -u nas-managed-services-reconcile.service -u nas-v2-apply-failed.service \
  -u 'nas-v2-apply-rollback-*.service' \
  -u nas-managed-services-dirty.service -u caddy.service -u nas-caddy.service \
  -u nas-cockpit-sso.service -u nas-cockpit-gate.service -u cockpit.service -u 'cockpit-wsinstance*.service'
record process-waits ps -eo user,pid,ppid,stat,wchan:32,comm
record pending-systemd-jobs systemctl list-jobs --no-pager
record failed-units systemctl --failed --no-legend --plain --no-pager
record identity-unit-state systemctl show --no-pager \
  --property=Id,LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,InvocationID,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic \
  authentik-migrate.service 'nas-health-alert@*.service'
record identity-and-gate-journal journalctl -b --no-pager -o short-iso-precise \
  -u authentik-migrate.service -u 'nas-health-alert@*.service' \
  -u authentik.service -u caddy.service -u nas-cockpit-sso.service
exit "$result"
GUEST_DIAGNOSTICS
}

finish() {
  local status=$? diagnostics_status=125 cleanup_status=0
  trap - EXIT INT TERM RETURN
  if [[ "${ssh_ready:-0}" == 1 ]]; then
    diagnostics_status=0
    collect_guest_diagnostics >"$EVIDENCE_DIR/guest-diagnostics.log" 2>&1 || diagnostics_status=$?
  else
    printf 'Guest SSH readiness was not established; diagnostics unavailable.\n' >"$EVIDENCE_DIR/guest-diagnostics.log"
  fi
  # Capture read-only guest evidence before closing the master or removing overlays.
  (cleanup) || cleanup_status=$?
  if ! printf 'workload\t%s\nworkloadExit\t%s\nguestDiagnosticsExit\t%s\ncleanupExit\t%s\n' \
    browser "$status" "$diagnostics_status" "$cleanup_status" >"$EVIDENCE_DIR/result.tsv"; then
    printf 'warning: could not retain final-VM exit evidence\n' >&2
    if ((status == 0)); then status=1; fi
  fi
  if ((diagnostics_status != 0)); then
    printf 'warning: guest diagnostics incomplete (exit %s); see %s\n' "$diagnostics_status" "$EVIDENCE_DIR" >&2
  fi
  if ((status == 0 && cleanup_status != 0)); then status=$cleanup_status; fi
  exit "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cleanup

qemu-img create -q -f qcow2 -F qcow2 -b "$OS_DISK" "$OVERLAY"
qemu-img create -q -f qcow2 -F qcow2 -b "$INSTALLED_DATA_DISK" "$DATA_DISK"

accel=(-machine accel=tcg -cpu max)
if [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then
  accel=(-enable-kvm -cpu host)
fi

log "Booting disposable overlay of the verified installed NAS"
qemu-system-x86_64 \
  "${accel[@]}" \
  -m "$MEMORY_MIB" -smp "$CPUS" \
  -drive "file=$OVERLAY,format=qcow2,if=virtio" \
  -drive "file=$DATA_DISK,format=qcow2,if=virtio" \
  -device virtio-rng-pci \
  -netdev "user,id=net0,hostfwd=tcp:$HOST_BIND_ADDRESS:$SSH_PORT-:22,hostfwd=tcp:$HOST_BIND_ADDRESS:$HTTP_PORT-:80,hostfwd=tcp:$HOST_BIND_ADDRESS:$HTTPS_PORT-:443" \
  -device virtio-net-pci,netdev=net0 \
  -display none -serial "file:$BOOT_LOG" -daemonize -pidfile "$PIDFILE"

ssh_control_dir="$(mktemp -d "${TMPDIR:-/tmp}/nas-final-vm-ssh.XXXXXX")"
ssh_args=(
  -i "$SSH_KEY"
  -o IdentitiesOnly=yes
  -o PasswordAuthentication=no
  -o KbdInteractiveAuthentication=no
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o ConnectTimeout=2
  # Reuse the successful readiness transport; never retry a mutating command.
  -o ControlMaster=auto
  -o ControlPersist=60s
  -o "ControlPath=$ssh_control_dir/control"
  -p "$SSH_PORT"
)

for _ in $(seq 1 180); do
  if ssh "${ssh_args[@]}" admin@"${HOST_BIND_ADDRESS:-127.0.0.1}" true >/dev/null 2>&1; then break; fi
  sleep 2
done
ssh "${ssh_args[@]}" admin@"${HOST_BIND_ADDRESS:-127.0.0.1}" true >/dev/null 2>&1 || {
  cat "$BOOT_LOG" >&2 || true
  die "final browser VM did not become reachable over SSH"
}
ssh_ready=1

log "Verifying canonical locked-boot activation and health in the disposable overlays"
ssh "${ssh_args[@]}" admin@"${HOST_BIND_ADDRESS:-127.0.0.1}" \
  'sudo -n nas-vm-guest-test --setup-reboot-e2e --verify'

# Requests and sleeps share the existing 90 x 2-second readiness allowance.
console_deadline=$((SECONDS + 180))
console_ready=0
for _ in $(seq 1 90); do
  remaining=$((console_deadline - SECONDS))
  ((remaining > 0)) || break
  if curl --fail --insecure --silent --show-error --connect-timeout 2 \
    --max-time "$((remaining < 2 ? remaining : 2))" \
    --resolve "nas-test.local:$HTTPS_PORT:${HOST_BIND_ADDRESS:-127.0.0.1}" "https://nas-test.local:$HTTPS_PORT/cockpit/" >/dev/null 2>&1; then
    if ((SECONDS < console_deadline)); then console_ready=1; fi
    break
  fi
  remaining=$((console_deadline - SECONDS))
  ((remaining > 0)) || break
  sleep "$((remaining < 2 ? remaining : 2))"
done
((console_ready == 1)) || die "Authenticated console gate did not become reachable"

log "Running deterministic authenticated and unauthenticated browser checks against the final VM"
readback="$ssh_control_dir/reconcile-readback"
{
  printf '#!/usr/bin/env bash\n'
  printf 'exec timeout --kill-after=2s 15s ssh'
  printf ' %q' "${ssh_args[@]}" "admin@$HOST_BIND_ADDRESS" 'sudo -n timeout 12s bash -s'
  printf ' < %q\n' "$ROOT/tests/vm/final-browser-reconcile-readback.sh"
} >"$readback"
chmod 0700 "$readback"
CI=1 \
NAS_BROWSER_SUITE=vm \
NAS_VM_BASE_URL="https://nas-test.local:$HTTPS_PORT" \
NAS_VM_TEST_USER="$TEST_USER" \
NAS_VM_TEST_PASSWORD="$TEST_PASSWORD" \
NAS_VM_RECONCILE_READBACK="$readback" \
PLAYWRIGHT_HTML_OUTPUT_DIR="$EVIDENCE_DIR/playwright-report" \
npm --prefix "$ROOT/cockpit" exec -- playwright test --config "$ROOT/cockpit/e2e/playwright.config.mjs" \
  --output "$EVIDENCE_DIR/test-results"
log "Verify the installed service after the browser suite restores its name"
ssh "${ssh_args[@]}" admin@"${HOST_BIND_ADDRESS:-127.0.0.1}" \
  'sudo -n bash -s -- verify-applied-authority' <<'AUTHORITY'
set -euo pipefail
status=$(nas-managed-services-control status)
jq -e '(.services | map(select(.id == "vm-oci-persist")) | length == 1)
  and (.services[] | select(.id == "vm-oci-persist") | .verified == true)' <<<"$status" >/dev/null || {
  jq '.services[] | select(.id == "vm-oci-persist")' <<<"$status" >&2
  echo "the edited service is not verified against the applied generation" >&2
  exit 1
}
AUTHORITY
ssh "${ssh_args[@]}" admin@"${HOST_BIND_ADDRESS:-127.0.0.1}" \
  'sudo -n nas-vm-guest-test --oci-probe remove'

log "Final installed-VM browser checks passed"
