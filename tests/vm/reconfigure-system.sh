#!/usr/bin/env bash
set -Eeuo pipefail

SOURCE="${NAS_TEST_SOURCE:-/var/lib/nas-test/repo}"
SENTINEL="${NAS_TEST_INSTALL_SENTINEL:-/var/lib/nas-install-test/reinstall-sentinel}"
TIMEOUT="${NAS_TEST_REBUILD_TIMEOUT:-1800}"
PACKAGE_UPGRADE="${NAS_TEST_PACKAGE_UPGRADE:-0}"
UPGRADE_STATE=/var/lib/nas-test/package-upgrade
HOST_CACHE="${NAS_TEST_HOST_CACHE:-0}"
NAS_QEMU_GUEST_CACHE_OPTIONS=()

log() { printf '\n==> %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
rebuild() {
  local status
  if timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
    "$TIMEOUT" nixos-rebuild "$@" "${NAS_QEMU_GUEST_CACHE_OPTIONS[@]}" --option warn-dirty false; then
    if [[ "$PACKAGE_UPGRADE" == 0 ]]; then
      nas-vm-guest-test --oci-probe verify --stage "rebuild $1" || return $?
    fi
    return 0
  else
    status=$?
  fi
  printf 'VM-REBUILD-FAILURE: exit %s; collecting read-only diagnostics\n' "$status" >&2
  # Snapshot monitoring may use cached inventory; retain both views on failure.
  timeout --kill-after=2s 15s systemctl --failed --no-pager >&2 || true
  timeout --kill-after=2s 15s journalctl --boot --no-pager --lines=100 \
    --unit=sanoid.service --unit=nas-zfs-snapshot-health.service >&2 || true
  timeout --kill-after=2s 15s zfs get -Hrpt snapshot creation >&2 || true
  timeout --kill-after=2s 15s stat /var/cache/sanoid/snapshots.txt >&2 || true
  timeout --kill-after=2s 15s cat /var/cache/sanoid/snapshots.txt >&2 || true
  return "$status"
}
check_doctor() {
  local report="$1" status=0
  nas-doctor --json >"$report" || status=$?
  if [[ "$status" -ne 0 ]]; then
    cat "$report" >&2
    return "$status"
  fi
}

core_package_paths() {
  local executable
  for executable in systemctl bash ls ssh nix; do
    [[ -x "/run/current-system/sw/bin/$executable" ]] || fail "core executable missing: $executable"
    readlink -f "/run/current-system/sw/bin/$executable" || return
  done
}

verify_upgrade_state() {
  [[ -s "$UPGRADE_STATE/config.sha256" ]] || fail "missing pre-upgrade configuration manifest"
  sha256sum --check --quiet "$UPGRADE_STATE/config.sha256" >&2 ||
    fail "OS package upgrade changed persistent configuration or data"
  [[ "$(cat "$SENTINEL")" == preserve-me ]] || fail "package upgrade destroyed the persistence sentinel"
  nas-setup status | jq -e '.runtimeSecretsActive and .poolPresent and .datasetPresent and .setupState' >/dev/null
  [[ "$(zpool get -H -o value health tank)" == ONLINE ]] || fail "upgraded storage pool is unhealthy"
  findmnt -n -o FSTYPE,SOURCE,TARGET /tank | grep '^zfs tank/nas /tank$' >/dev/null
  systemctl is-active --quiet sshd.service || fail "upgraded SSH service is inactive"
}

if [[ "${1:-}" == --verify-package-upgrade ]]; then
  [[ -s "$UPGRADE_STATE/reviewed-system" && -s "$UPGRADE_STATE/reviewed-core" ]] ||
    fail "missing reviewed upgrade generation evidence"
  [[ "$(readlink -f /run/booted-system)" == "$(cat "$UPGRADE_STATE/reviewed-system")" ]] ||
    fail "reboot did not load the upgraded system generation"
  [[ "$(readlink -f /run/current-system)" == "$(cat "$UPGRADE_STATE/reviewed-system")" ]] ||
    fail "reboot changed the active upgraded generation"
  actual_core="$(core_package_paths)" || fail "could not identify rebooted core packages"
  [[ "$actual_core" == "$(cat "$UPGRADE_STATE/reviewed-core")" ]] ||
    fail "reboot changed the upgraded core packages"
  verify_upgrade_state
  printf '{"ok":true,"packageUpgrade":true,"configurationPreserved":true,"rebootVerified":true}\n'
  exit 0
fi

[[ -f "$SOURCE/flake.nix" ]] || fail "reviewed source flake is missing: $SOURCE"
[[ "$(cat "$SENTINEL" 2>/dev/null || true)" == preserve-me ]] || fail "installer persistence sentinel is missing"
[[ "$PACKAGE_UPGRADE" == 0 || "$PACKAGE_UPGRADE" == 1 ]] || fail "invalid package upgrade test mode"
# shellcheck source=/dev/null
source "$SOURCE/scripts/lib/nas-qemu-cache.sh"
nas_qemu_guest_cache_options "$HOST_CACHE" /run/nas-qemu-cache

# The official ISO test creates a fresh pool shortly before the generation
# drills. If the real 06:00 health timer fires before Sanoid's first hourly
# snapshot, its valid "no snapshots" alarm also makes nixos-rebuild report an
# unrelated failed unit. Establish a real snapshot baseline rather than
# disabling monitoring or treating Sanoid's exit 2 as success.
log "Initialize and verify Sanoid snapshots before NixOS generation drills"
if [[ "$PACKAGE_UPGRADE" == 0 ]]; then
  if ! timeout --kill-after=5s 180s nas-vm-initialize-oci-snapshots; then
    fail "could not initialize the OCI dataset's Sanoid policy snapshots"
  fi
fi
if ! timeout --kill-after=5s 180s systemctl start nas-zfs-manual-snapshot.service; then
  journalctl -u nas-zfs-manual-snapshot.service --no-pager -n 50 >&2 || true
  fail "could not initialize the first Sanoid snapshots"
fi
systemctl reset-failed nas-zfs-snapshot-health.service
if ! timeout --kill-after=5s 90s systemctl start nas-zfs-snapshot-health.service; then
  journalctl -u nas-zfs-snapshot-health.service --no-pager -n 50 >&2 || true
  fail "freshly initialized Sanoid snapshots did not pass live-inventory health checks"
fi

configuration=nas-qemu
if [[ "$PACKAGE_UPGRADE" == 1 ]]; then
  # shellcheck source=/dev/null
  source "$SOURCE/tests/vm/package-upgrade-baseline.sh"
  configuration="$PACKAGE_UPGRADE_FLAKE"
  log "Promote the initialized older NixOS baseline to the reviewed lock"
  # The normal first post-setup unlock rotates the original Authentik key.
  # Do not mistake that legitimate database write for an upgrade regression.
  [[ ! -e /var/lib/nas-control-plane/authentik-credentials/environment ]] ||
    fail "package-upgrade baseline must complete the first post-setup unlock before hashing"
  install -d -m 0700 "$UPGRADE_STATE"
  [[ ! -e "$UPGRADE_STATE/config.sha256" ]] || fail "upgrade fixture already exists; use a fresh VM"
  # A non-semantic marker detects accidental reseeding of identical V2 defaults.
  printf '\n# OS package upgrade preservation fixture\n' >> /var/lib/nas-control/services/cockpit.yaml
  printf 'package-upgrade-data\n' > /tank/shares/package-upgrade-sentinel
  (
    umask 077
    sha256sum /var/lib/nas-control/services/*.yaml \
      /var/lib/nas-control-plane/nas-secrets/NAS.kdbx \
      /var/lib/nas-first-start/first-run.json \
      /var/lib/nas-setup/local-administrator.json \
      /tank/shares/package-upgrade-sentinel "$SENTINEL" > "$UPGRADE_STATE/config.sha256"
  )
  older_system="$(readlink -f /run/current-system)"
  older_core="$(core_package_paths)" || fail "could not identify baseline core packages"
  rebuild switch --flake "path:$SOURCE#$configuration"
  reviewed_system="$(readlink -f /run/current-system)"
  reviewed_core="$(core_package_paths)" || fail "could not identify upgraded core packages"
  [[ "$reviewed_system" != "$older_system" ]] || fail "upgrade did not activate a distinct generation"
  [[ "$reviewed_core" != "$older_core" ]] || fail "upgrade did not change any tested core OS package"
  verify_upgrade_state
  printf '%s\n' "$reviewed_system" > "$UPGRADE_STATE/reviewed-system"
  printf '%s\n' "$reviewed_core" > "$UPGRADE_STATE/reviewed-core"
  # The fresh installer retains candidate rollback, OCI, and full browser drills.
  exit 0
fi

log "Reviewed configuration dry-activate, test, and switch"
rebuild dry-activate --flake "path:$SOURCE#$configuration"
rebuild test --flake "path:$SOURCE#$configuration"
rebuild switch --flake "path:$SOURCE#$configuration"
reviewed_system="$(readlink -f /run/current-system)"
[[ -n "$reviewed_system" ]] || fail "could not identify reviewed system generation"
[[ "$(cat "$SENTINEL")" == preserve-me ]] || fail "reviewed switch destroyed unrelated persistent state"
check_doctor /tmp/nas-post-reconfigure-doctor.json

work="$(mktemp -d /var/tmp/nas-reconfigure-test.XXXXXX)"
trap 'rm -rf "$work"' EXIT

log "Invalid candidate must fail without activation"
cp -a "$SOURCE/." "$work/invalid/"
python3 - "$work/invalid/tests/nixos/qemu-installed.nix" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
pos = text.rfind("\n}")
if pos < 0:
    raise SystemExit("could not locate qemu-installed.nix module terminator")
text = text[:pos] + '''\n  assertions = [ { assertion = false; message = "intentional QEMU rejected-candidate test"; } ];\n''' + text[pos:]
path.write_text(text, encoding="utf-8")
PY
if rebuild test --flake "path:$work/invalid#$configuration" >/tmp/nas-invalid-generation.log 2>&1; then
  fail "intentionally invalid candidate unexpectedly activated"
fi
[[ "$(readlink -f /run/current-system)" == "$reviewed_system" ]] || fail "failed candidate changed /run/current-system"
[[ "$(cat "$SENTINEL")" == preserve-me ]] || fail "failed candidate damaged persistent state"
grep -q 'intentional QEMU rejected-candidate test' /tmp/nas-invalid-generation.log || \
  fail "invalid candidate failed for an unexpected reason"
nas-vm-guest-test --oci-probe verify --stage rejected-candidate

log "Candidate switch and system generation rollback"
cp -a "$SOURCE/." "$work/candidate/"
python3 - "$work/candidate/tests/nixos/qemu-installed.nix" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
pos = text.rfind("\n}")
if pos < 0:
    raise SystemExit("could not locate qemu-installed.nix module terminator")
text = text[:pos] + '''\n  environment.etc."nas-generation-test".text = "candidate-generation\\n";\n''' + text[pos:]
path.write_text(text, encoding="utf-8")
PY
rebuild switch --flake "path:$work/candidate#$configuration"
candidate_system="$(readlink -f /run/current-system)"
[[ "$candidate_system" != "$reviewed_system" ]] || fail "candidate did not create a distinct system generation"
grep -qx 'candidate-generation' /etc/nas-generation-test || fail "candidate generation marker is missing"
[[ "$(cat "$SENTINEL")" == preserve-me ]] || fail "candidate switch damaged persistent state"

rebuild --rollback switch --flake "path:$SOURCE#${configuration:-nas-qemu}"
[[ "$(readlink -f /run/current-system)" != "$candidate_system" ]] || fail "nixos-rebuild --rollback left candidate active"
[[ ! -e /etc/nas-generation-test ]] || fail "rollback left candidate generation marker active"
[[ "$(cat "$SENTINEL")" == preserve-me ]] || fail "rollback damaged persistent state"

log "Return to the reviewed configuration after rollback drill"
rebuild switch --flake "path:$SOURCE#$configuration"
[[ ! -e /etc/nas-generation-test ]] || fail "reviewed generation retained candidate-only marker"
[[ "$(cat "$SENTINEL")" == preserve-me ]] || fail "final reviewed switch damaged persistent state"
check_doctor /tmp/nas-post-rollback-doctor.json
printf '{"ok":true,"invalidCandidateRejected":true,"rollbackVerified":true}\n'
