#!/usr/bin/env bash
set -Eeuo pipefail

ZFS_DEVICE="${1:-${NAS_TEST_ZFS_DEVICE:-/dev/vdb}}"
KEEPASS_PASSWORD="${NAS_TEST_KEEPASS_PASSWORD:-nixos-nas-vm-test-password}"
TEST_TIMEOUT="${NAS_TEST_TIMEOUT:-$(nas_vm_ordinary_wait_seconds)}"

on_error() {
  local rc=$?
  # Never log BASH_COMMAND: it and its arguments can contain secrets.
  local source_file="${BASH_SOURCE[1]:-${BASH_SOURCE[0]}}"
  local source_line="${BASH_LINENO[0]:-0}"
  local source_function="${FUNCNAME[1]:-main}"
  printf '\nEncrypted VM validation failed with status %s at %s:%s (%s): %s\n' \
    "$rc" "$source_file" "$source_line" "$source_function" \
    "$(nas_vm_source_line "$source_file" "$source_line")" >&2
  systemctl --failed --no-pager >&2 || true
  journalctl -b -n 250 --no-pager >&2 || true
  zpool status >&2 || true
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

wait_oneshot_completed() {
  local unit=$1 started state result deadline=$((SECONDS + TEST_TIMEOUT))
  while ((SECONDS < deadline)); do
    started="$(systemctl show "$unit" --property=ExecMainStartTimestampMonotonic --value)"
    state="$(systemctl show "$unit" --property=ActiveState --value)"
    result="$(systemctl show "$unit" --property=Result --value)"
    if [[ "$started" != 0 && "$state" != activating && "$result" == success ]]; then
      return 0
    fi
    if [[ "$state" == failed || ( "$started" != 0 && "$state" != activating && "$result" != success ) ]]; then
      systemctl status "$unit" --no-pager >&2 || true
      fail "$unit did not complete successfully"
    fi
    sleep 2
  done
  systemctl status "$unit" --no-pager >&2 || true
  fail "timed out waiting for $unit to complete"
}

wait_reconciliation_idle() {
  local started state result
  started="$(systemctl show nas-managed-services-reconcile.service --property=ExecMainStartTimestampMonotonic --value)"
  state="$(systemctl show nas-managed-services-reconcile.service --property=ActiveState --value)"
  result="$(systemctl show nas-managed-services-reconcile.service --property=Result --value)"
  # The lock drill needs an idle, successful reconciliation, not a new compile
  # when the already-applied generation is clean. Never skip pending or failed work.
  if [[ -e /run/nas-control/reconcile.pending || "$state" != inactive || "$result" != success || ! "$started" =~ ^[1-9][0-9]*$ ]]; then
    systemctl start nas-managed-services-reconcile.service
  fi
  wait_oneshot_completed nas-managed-services-reconcile.service
  wait_inactive nas-managed-services-reconcile.service
  [[ ! -e /run/nas-control/reconcile.pending ]] || fail "managed-services reconciliation remains pending"
}

# The status and the redirect of a request without a sign-in.
site_response() {
  curl --silent --insecure --output /dev/null --write-out '%{http_code} %{redirect_url}' \
    --connect-timeout 3 --max-time 20 --resolve nas-test.local:443:127.0.0.1 "https://nas-test.local$1" || true
}

wait_site() {
  local path=$1 expected=$2 response='' deadline=$((SECONDS + TEST_TIMEOUT))
  while ((SECONDS < deadline)); do
    response="$(site_response "$path")"
    # shellcheck disable=SC2053
    [[ "$response" == $expected ]] && return 0
    sleep 2
  done
  journalctl -b -n 80 --no-pager -u caddy.service -u authentik.service -u nas-authentik-proxy-outpost.service >&2
  fail "$path did not answer as expected ($response)"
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
  # Keep cwd off /tank so the encryption-root lock can unmount the dataset.
  if [[ -r /var/lib/nas-setup/local-administrator.json ]]; then
    prime_nasadmin_sudo
    runuser -u nasadmin -- env -C / HOME=/tank/homes/nasadmin PATH="$PATH" "$@"
  else
    runuser -u admin -- env -C / HOME=/home/admin PATH="$PATH" "$@"
  fi
}

activate_secrets() {
  retry_on_operation_busy run_as_admin_with_stdin "$(nas_vm_timeout_value secretActivation)" nas-secrets activate-stdin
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

log "Verify encrypted fixture starts locked"
! systemctl is-active --quiet cockpit.socket || fail "stock Cockpit socket must stay inactive while locked"
wait_active nas-cockpit-sso.service
[[ -S /run/nas-cockpit-sso/ws.sock ]] || fail "Cockpit permissioned Unix listener is missing"
! ss -ltnp | grep -F 'cockpit-ws' || fail "Unauthenticated Cockpit root bridge opened a TCP listener"
! ss -tln | grep -E ':9092[[:space:]]' >/dev/null || fail "Unauthenticated root Cockpit TCP listener is exposed"
[[ ! -e /run/nas-secrets/ready ]] || fail "runtime secrets were unexpectedly active"
! systemctl is-active --quiet nas-protected-services.target || fail "protected services started before unlock"
[[ ! -e /run/nas-control/effective.json ]] || fail "managed state was compiled before unlock"
systemctl start nas-managed-services-authentik-reconcile.service
[[ "$(systemctl show nas-managed-services-authentik-reconcile.service --property=ConditionResult --value)" == no ]] || \
  fail "managed Authentik projection was not condition-skipped while locked"
[[ "$(systemctl show nas-managed-services-authentik-reconcile.service --property=ExecMainStartTimestampMonotonic --value)" == 0 ]] || \
  fail "managed Authentik projection executed before unlock"
[[ "$(systemctl show nas-managed-services-authentik-reconcile.service --property=ActiveState --value)" == inactive ]] || \
  fail "managed Authentik projection is not inactive while locked"
doctor_status=0
nas-doctor --json > /tmp/nas-before-setup-doctor.json || doctor_status=$?
((doctor_status <= 2)) || fail "nas-doctor did not produce a pre-setup report"
jq -e 'any(.checks[]; .id == "state.authority.copyparty-config" and .status == "info" and .observation == "missing")' \
  /tmp/nas-before-setup-doctor.json || fail "the doctor reported NAS data authority before storage setup"

for _ in $(seq 1 60); do
  [[ -b "$ZFS_DEVICE" ]] && break
  sleep 1
done
[[ -b "$ZFS_DEVICE" ]] || fail "ZFS test disk did not appear: $ZFS_DEVICE"

log "Run first-time setup through the encrypted-ZFS path"
install -d -m 0700 -o admin -g users /var/lib/nas-test/setup
printf '%s\n' 'nasadmin-vm-password' >/var/lib/nas-test/setup/nasadmin.password
chmod 0600 /var/lib/nas-test/setup/nasadmin.password
plan_path=/var/lib/nas-test/setup/encrypted-first-start.json
[[ ! -e "$plan_path" ]] || fail "encrypted setup unexpectedly has a prepared plan"

plan_refused() {
  local reason=$1 topology=$2 error=/tmp/nas-refused-plan.log
  shift 2
  if jq -cn --arg topology "$topology" '{storage:{createPool:true,devices:$ARGS.positional,topology:$topology,wipeDevices:true}, pool:"vault"}' \
    --args "$@" | nas-setup create-first-start-plan --config "$plan_path" >/dev/null 2>"$error"; then
    fail "setup accepted a $topology that ZFS cannot build on $*"
  fi
  grep -qF "$reason" "$error" || { cat "$error" >&2; fail "setup did not say why it refused $*"; }
  [[ ! -e "$plan_path" ]] || fail "a refused plan was written"
}
modprobe null_blk nr_devices=1 zoned=1 gb=1 zone_size=64
udevadm settle
nas-setup storage-options >/tmp/nas-storage-options.json
jq -e --arg device "$(readlink -f "$ZFS_DEVICE")" '
  (.devices[] | select(.path == "/dev/nullb0") | .refusal | contains("host-managed SMR")) and
  (.devices[] | select(.path == $device) | has("refusal") | not)' /tmp/nas-storage-options.json >/dev/null || {
  cat /tmp/nas-storage-options.json >&2
  fail "the storage options do not tell an SMR disk from a conventional one"
}
plan_refused "/dev/nullb0 cannot be used for the pool: it is a host-managed SMR disk" single /dev/nullb0
modprobe -r null_blk
truncate -s 128M /tmp/nas-small-disk
truncate -s 192M /tmp/nas-large-disk
small_disk="$(losetup --find --show /tmp/nas-small-disk)"
large_disk="$(losetup --find --show /tmp/nas-large-disk)"
plan_refused "its size differs by more than 16 MiB" mirror "$small_disk" "$large_disk"
losetup --detach "$small_disk" "$large_disk"
rm -f /tmp/nas-small-disk /tmp/nas-large-disk
pass "setup refuses disks that ZFS cannot use and says why"

log "Adopt the pool of another system"
old_passphrase='passphrase of the old system'
zpool create -f -O mountpoint=/mnt/tank -O acltype=nfsv4 -O compression=lz4 vault "$ZFS_DEVICE"
zfs create vault/media
zfs create vault/media/films
printf '%s\n' "$old_passphrase" | zfs create -o encryption=on -o keyformat=passphrase -o keylocation=prompt vault/media/private
zfs create vault/unknown
echo film >/mnt/tank/media/films/film
echo secret >/mnt/tank/media/private/secret
zfs get -H -s local,default,inherited -o name,property,value -r mountpoint,acltype,compression,readonly vault >/var/lib/nas-test/old-properties
pool_features="$(zpool get -H -o property,value all vault | grep feature@)"
zpool export vault
plan_refused "already hold a ZFS pool named vault" single "$ZFS_DEVICE"
wait_active nas-setup-api.service
setup_sock=/run/nas-setup-api/setup.sock
setup_api=http://localhost/setup/api
storage_request() {
  curl --fail-with-body --silent --show-error --max-time 120 -H 'Content-Type: application/json' --data-binary "$2" \
    --unix-socket "$setup_sock" "$setup_api/storage/$1"
}
storage_request inspect '{"pool":"vault"}' >/tmp/nas-pool-inspection.json
jq -e '.blocking == [] and (.volumes | map(.name) | contains(["vault/media/films", "vault/unknown"])) and
  (.volumes[] | select(.name == "vault/media/private") | .key == "passphrase")' /tmp/nas-pool-inspection.json >/dev/null || {
  cat /tmp/nas-pool-inspection.json >&2
  fail "the inspection does not show what the pool holds"
}
! zpool list -H vault >/dev/null 2>&1 || fail "the inspection left the pool imported"
storage_request import '{"pool":"vault","dataset":"vault/box"}' >/tmp/nas-pool-import.json
jq -e '.poolPresent == true and .importable == []' /tmp/nas-pool-import.json >/dev/null || {
  cat /tmp/nas-pool-import.json >&2
  fail "the pool was not imported"
}
[[ -z "$(findmnt --noheadings --types zfs || true)" ]] || fail "the import mounted datasets of the other system"
[[ "$(zpool get -H -o property,value all vault | grep feature@)" == "$pool_features" ]] || fail "the import upgraded the pool"
pass "setup shows the pool of another system without writing to it and imports it without an upgrade"

jq -cn '{storage:{createPool:false}, algorithm:"aes-128-gcm"}' | \
  nas-setup create-first-start-plan --config "$plan_path" >/tmp/nas-encrypted-plan.json
plan_digest="$(jq -er '.planDigest' /tmp/nas-encrypted-plan.json)"
make_setup_payload() {
  python3 -c 'import json,sys,pathlib; json.dump({"keepass":sys.stdin.readline().rstrip("\n"), "administrator":{"username":"nasadmin", "name":"NAS Administrator", "email":"nasadmin@nas-test.local", "password":pathlib.Path(sys.argv[1]).read_text().rstrip("\n")}},sys.stdout)' \
    /var/lib/nas-test/setup/nasadmin.password
}
make_setup_api_payload() {
  python3 -c 'import json,sys; value=json.load(sys.stdin); value["password"]=value.pop("keepass"); value.update(planDigest=sys.argv[1], devices=[], allowDestructiveStorage=False, encryptStorage=True); json.dump(value,sys.stdout)' \
    "$1"
}
curl --fail --silent --show-error --max-time 60 --unix-socket "$setup_sock" \
  "$setup_api/first-start" >/tmp/nas-encrypted-api-plan.json
jq -e --arg digest "$plan_digest" '.status == "ready" and .planDigest == $digest' \
  /tmp/nas-encrypted-api-plan.json >/dev/null || fail "setup API did not expose the CLI-created plan"
stale_code="$(nas_vm_run_with_secret_stdin "$KEEPASS_PASSWORD" make_setup_payload | \
  make_setup_api_payload "$(printf '0%.0s' {1..64})" | \
  curl --silent --show-error --max-time 60 -o /tmp/nas-api-stale-plan.json -w '%{http_code}' \
    -H 'Content-Type: application/json' --data-binary @- --unix-socket "$setup_sock" "$setup_api/first-start/run")"
[[ "$stale_code" == 400 ]] || fail "setup API accepted a stale plan digest (HTTP $stale_code)"
jq -e '.error | contains("plan is stale")' /tmp/nas-api-stale-plan.json >/dev/null || \
  fail "setup API stale plan rejection was not diagnostic"
[[ ! -e /var/lib/nas-control-plane/nas-secrets/NAS.kdbx ]] || fail "rejected API setup created secrets"
! zfs list -H vault/box >/dev/null 2>&1 || fail "rejected API setup created storage"
pass "setup API rejects a stale plan digest before mutation"
if nas_vm_run_with_secret_stdin "$KEEPASS_PASSWORD" make_setup_payload | \
  env NAS_SETUP_ALLOW_ROOT=1 nas-setup first-start --config "$plan_path" \
    --secret-payload-stdin --encrypt-storage --confirm-plan-digest "$(printf '0%.0s' {1..64})" \
    >/tmp/nas-cli-stale-plan.json 2>/tmp/nas-cli-stale-plan.err; then
  fail "CLI setup accepted a stale plan digest"
fi
grep -qi 'no longer matches' /tmp/nas-cli-stale-plan.err
[[ ! -e /var/lib/nas-control-plane/nas-secrets/NAS.kdbx ]] || fail "rejected CLI setup created secrets"
! zfs list -H vault/box >/dev/null 2>&1 || fail "rejected CLI setup created storage"
job_submission="$(nas_vm_run_with_secret_stdin "$KEEPASS_PASSWORD" make_setup_payload | \
  make_setup_api_payload "$plan_digest" | \
  curl --fail-with-body --silent --show-error --max-time 60 -H 'Content-Type: application/json' \
    --data-binary @- --unix-socket "$setup_sock" "$setup_api/first-start/run")"
job_capability="$(jq -er '.capability | select(test("^[0-9a-f]{48}$"))' <<<"$job_submission")"
job_deadline=$((SECONDS + $(nas_vm_timeout_value encryptedFirstStart)))
job_status=pending job_result=""
while ((SECONDS < job_deadline)); do
  if job_result="$(printf 'header = "X-NAS-Setup-Capability: %s"\n' "$job_capability" | \
    curl --config - --fail-with-body --silent --show-error --max-time 30 --unix-socket "${setup_sock%/*}/capability.sock" \
      "$setup_api/first-start/job" 2>&1)"; then
    job_status="$(jq -er .status <<<"$job_result")"
    [[ "$job_status" == complete || "$job_status" == failed ]] && break
  fi
  sleep 2
done
[[ "$job_status" == complete ]] || {
  printf '%s\n' "$job_result" >&2
  fail "encrypted setup did not complete (status $job_status)"
}
jq -e '.result | type == "object"' <<<"$job_result" >/dev/null
jq '.result' <<<"$job_result" >/tmp/nas-encrypted-setup.json
unset job_submission job_capability
jq -e '.status == "complete" and (.storage | .createdPool == false and .createdDataset == true) and .storage.encrypted == true and .localAdministrator.username == "nasadmin"' \
  /tmp/nas-encrypted-setup.json >/dev/null || fail "encrypted setup did not complete with verification"
wait_oneshot_completed nas-managed-services-authentik-reconcile.service
[[ "$(systemctl show nas-managed-services-authentik-reconcile.service --property=ConditionResult --value)" == yes ]] || \
  fail "managed Authentik projection was skipped after secret activation"
[[ -s /var/lib/nas-control/authentik-v2-objects.json ]] || fail "managed Authentik projection did not commit its object manifest"
pass "managed Authentik projection executes after secret activation"
issuer="https://nas-test.local:8443/identity/application/o/sso-vaultwarden/"
curl --silent --show-error --insecure --fail --max-time 20 --resolve nas-test.local:8443:127.0.0.1 \
  "${issuer}.well-known/openid-configuration" |
  jq -e --arg issuer "$issuer" '.issuer == $issuer' >/dev/null ||
  fail "Vaultwarden cannot discover its canonical OIDC issuer on the forwarded port"
pass "the forwarded Vaultwarden authority answers locally with the same issuer"

nas-managed-services-control status | jq -e '.schemaVersion == 3 and (.services | length > 0)' >/dev/null
nas-managed-services-control document | jq -e '.document.services | type == "object"' >/dev/null
pass "nas-managed-services-control reports the seeded V2 authority"
[[ "$(getent passwd akadmin)" == "" ]] || fail "the setup administrator was not retired after first start"
wait_active nas-protected-services.target
wait_active nas-storage-unlock.service
wait_active nas-storage-mount-guard.service
nas-storage mount-check
[[ "$(zfs get -H -o value encryptionroot vault/box)" == "vault/box" ]]
[[ "$(zfs get -H -o value encryption vault/box)" == "aes-128-gcm" ]] || fail "the dataset does not use the chosen cipher"
[[ "$(zfs get -H -o value keyformat vault/box)" == "hex" ]]
[[ "$(zfs get -H -o value keylocation vault/box)" == "file:///run/nas-secret-runtime/live/storage/key" ]]
[[ "$(zfs get -H -o value keystatus vault/box)" == "available" ]]
[[ "$(zfs get -H -o value mounted vault/box)" == "yes" ]]
[[ -f /run/nas-secrets/storage/key ]]
[[ "$(stat -c '%a:%U:%G' /run/nas-secrets/storage/key)" == "400:root:root" ]]
nas-setup status | jq -e '
  .runtimeSecretsActive == true and
  .poolPresent == true and
  .datasetPresent == true and
  .setupState.storage.encrypted == true
' >/dev/null
pass "nas-setup created and activated the encrypted storage stack"

log "Look for the user's data on the raw disks"
ciphertext() { python3 /var/lib/nas-test/repo/tests/vm/ciphertext.py "$@"; }
# Every disk counts, with the system disk and its swap. RAM disks are none.
mapfile -t raw_disks < <(lsblk --nodeps --noheadings --paths --output NAME,TYPE | awk '$2 == "disk" && $1 !~ "/(zram|ram|loop|zd)" { print $1 }')
((${#raw_disks[@]} >= 2)) || fail "the scan does not see the system disk and the data disk: ${raw_disks[*]}"
ciphertext plant /tank/shares /run/nas-vm-ciphertext
zfs create -o encryption=off -o mountpoint=/run/nas-vm-plain vault/vm-plain
ciphertext plant /run/nas-vm-plain /run/nas-vm-plaintext
sync
zpool sync vault
echo 3 >/proc/sys/vm/drop_caches
ciphertext scan present /run/nas-vm-plaintext "$ZFS_DEVICE" || fail "the scan misses data that is not encrypted, so it proves nothing"
ciphertext scan absent /run/nas-vm-ciphertext --key /run/nas-secrets/storage/key "${raw_disks[@]}" ||
  fail "a disk holds data, a file name or the key of the encrypted storage in the clear"
zfs destroy vault/vm-plain
rm -f -- /tank/shares/nas-ciphertext-* /run/nas-vm-ciphertext /run/nas-vm-plaintext
pass "the disks hold the user's data, its file name and the storage key only encrypted"

# A dataset without encryption below the encrypted one would hold plain files.
zfs create -o encryption=off -o mountpoint=none vault/box/vm-plain
! nas-storage mount-check 2>/tmp/nas-plain-child.err || fail "the mount guard accepts a plain dataset below the encrypted one"
grep -q 'vault/box/vm-plain is not encrypted' /tmp/nas-plain-child.err || fail "the mount guard does not name the plain dataset: $(cat /tmp/nas-plain-child.err)"
zfs destroy vault/box/vm-plain
nas-storage mount-check
pass "the mount guard refuses a plain dataset below the encrypted one"

log "Compare the record of the pool with the pool"
record=/var/lib/nas-storage/layout.json
jq -e '.pool == "vault" and .volume == "vault/box" and .encryption == "aes-128-gcm" and all(.groups[].disks[]; .id != "" and .size > 0)' \
  "$record" >/dev/null || fail "setup did not record the pool: $(cat "$record")"
cp "$record" /tmp/nas-storage-record
rm "$record"
systemctl start nas-storage-record.service
cmp "$record" /tmp/nas-storage-record || fail "the unit records the pool in another way than setup"
pass "the pool is recorded for a recovery"
# The activation runs as root and stores the record in the database.
vault=/var/lib/nas-control-plane/nas-secrets
[[ "$(stat -c %U "$vault/NAS.kdbx")" == "$(stat -c %U "$vault")" && "$(stat -c %U "$vault")" != root ]] || \
  fail "the administrator cannot open the KeePassXC database: $(ls -la "$vault")"
pass "the KeePassXC database still belongs to the administrator"

log "Show the datasets of the other system in the share tree"
# What is mounted in the share tree, or nothing.
share_source() { findmnt --noheadings --raw --types zfs --output SOURCE --mountpoint "/tank/shares/vm-media$1" || true; }
touch /var/lib/nas-test/existing-datasets
systemctl start nas-existing-datasets.service
[[ "$(share_source '')" == vault/media && "$(cat /tank/shares/vm-media/films/film)" == film ]] || \
  fail "the existing datasets are not in the share tree"
[[ -z "$(share_source /private)" && "$(stat -c '%a:%U' /tank/shares/vm-media/private)" == 555:root ]] || \
  fail "the place of a locked dataset takes data"
printf '%s\n' "$old_passphrase" | zfs load-key vault/media/private
systemctl restart nas-existing-datasets.service
[[ "$(cat /tank/shares/vm-media/private/secret)" == secret ]] || fail "an unlocked dataset is not mounted"
[[ "$(cat "/proc/$(systemctl show copyparty.service --property=MainPID --value)/root/tank/copyparty/shares/vm-media/private/secret")" == secret ]] || \
  fail "CopyParty does not see the existing datasets"
systemctl start nas-storage-snapshots.service
zfs list -H -t snapshot -o name vault/box | grep '^vault/box@autosnap_' >/dev/null || fail "the chosen dataset gets no snapshots"
[[ -z "$(zfs list -H -t snapshot -o name -r vault/media vault/unknown)" ]] || fail "a dataset without a schedule got snapshots"
[[ "$(zfs get -H -o value mounted vault/unknown)" == no ]] || fail "a dataset that nobody listed is mounted"
zfs get -H -s local,default,inherited -o name,property,value -r mountpoint,acltype,compression,readonly vault | grep -v '^vault/box' | \
  diff /var/lib/nas-test/old-properties - || fail "the properties of the other system changed"
pass "the existing datasets appear with their data, and nothing else of the pool does"

! retry_on_operation_busy run_as_admin nas-storage create-volume >/tmp/nas-storage-create-existing.log 2>&1 || \
  fail "direct encrypted-dataset command recreated an existing encryption root"
grep -q 'already exists' /tmp/nas-storage-create-existing.log
pass "direct encrypted-dataset command refuses to modify an existing encryption root"

log "Fault-inject every encrypted dataset creation step"
# Keep the known-good encryption root out of the command's configured name while the
# failure matrix repeatedly creates and tears down a brand-new vault/box. Locking first
# means the preserved dataset is unmounted and no protected consumer can write to it.
wait_reconciliation_idle
retry_on_operation_busy run_as_admin nas-storage lock
wait_inactive nas-protected-services.target
zfs rename vault/box vault/box-preserved
[[ "$(zfs get -H -o value mounted vault/box-preserved)" == "no" ]]
for step in create keylocation fingerprint canmount unmount unload-key; do
  rm -f "/tmp/nas-storage-fault-$step.out" "/tmp/nas-storage-fault-$step.err"
  if retry_on_operation_busy run_as_admin_with_stdin "$(nas_vm_ordinary_wait_seconds)" \
    env NAS_TEST_FAULT_INJECTION=1 NAS_TEST_ZFS_CREATE_FAIL_AFTER="$step" \
    nas-storage create-volume \
    >"/tmp/nas-storage-fault-$step.out" 2>"/tmp/nas-storage-fault-$step.err"; then
    fail "ZFS creation fault injection unexpectedly succeeded after $step"
  fi
  grep -Fq "Injected ZFS creation failure after $step" "/tmp/nas-storage-fault-$step.err" || {
    cat "/tmp/nas-storage-fault-$step.err" >&2
    fail "ZFS creation did not reach injected failure point $step"
  }
  ! zfs list -H vault/box >/dev/null 2>&1 || {
    zfs list -r vault >&2 || true
    fail "failed ZFS creation after $step left the transient vault/box dataset behind"
  }
  zfs list -H vault/box-preserved >/dev/null || fail "fault injection damaged the preserved encryption root"
  if find /run -maxdepth 1 -name 'nas-storage-create.*' -type f -print -quit | grep . >/dev/null; then
    fail "failed ZFS creation after $step leaked a temporary root key file"
  fi
  pass "failure after $step removes the newly-created encrypted dataset and temporary key"
done
zfs rename vault/box-preserved vault/box
ls -la /run/lock/nas-secrets.lock /run/nas-operations/ /run/nas-secret-runtime/ >&2 || true
activate_secrets >/tmp/nas-reactivate-matrix.log 2>&1 || {
  cat /tmp/nas-reactivate-matrix.log >&2 || true
  fail "secret reactivation after fault matrix failed"
}
wait_active nas-protected-services.target
wait_active nas-storage-unlock.service
wait_active nas-storage-mount-guard.service
nas-storage mount-check
pass "fault matrix of the encrypted dataset creation preserves and recovers the original dataset"

log "Export and verify the offline recovery key"
rm -f /tmp/nas-storage-recovery.key
retry_on_operation_busy run_as_admin_with_stdin "$(nas_vm_ordinary_wait_seconds)" nas-storage export-recovery-key /tmp/nas-storage-recovery.key
[[ "$(stat -c '%a:%U:%G' /tmp/nas-storage-recovery.key)" == "400:root:root" ]]
cmp -s /tmp/nas-storage-recovery.key /run/nas-secrets/storage/key
pass "recovery-key export matches the staged KeePassXC key"

blocked_output="$(mktemp -d /tmp/nas-storage-export-blocked.XXXXXX)"
touch "$blocked_output/marker"
if retry_on_operation_busy run_as_admin_with_stdin "$(nas_vm_ordinary_wait_seconds)" \
  nas-storage export-recovery-key "$blocked_output" >/tmp/nas-storage-export-blocked.log 2>&1; then
  fail "recovery-key export replaced a directory"
fi
grep -Fq 'publish recovery key:' /tmp/nas-storage-export-blocked.log
[[ -f "$blocked_output/marker" ]] || fail "failed publication damaged the existing destination"
if find /tmp -maxdepth 1 -type d -name '.nas-storage-key-*' -print -quit | grep . >/dev/null; then
  fail "failed publication left a recovery-key staging directory"
fi
rm -- "$blocked_output/marker"
rmdir -- "$blocked_output"
pass "failed publication preserves the existing destination and removes its staged key"

fingerprint_property=org.nixos:keystore-sha256
correct_fingerprint="$(zfs get -H -o value "$fingerprint_property" vault/box)"
zfs set "$fingerprint_property=$(printf '0%.0s' {1..64})" vault/box
if retry_on_operation_busy run_as_admin_with_stdin "$(nas_vm_ordinary_wait_seconds)" nas-storage export-recovery-key /tmp/nas-storage-mismatch.key \
  >/tmp/nas-storage-mismatch.log 2>&1; then
  zfs set "$fingerprint_property=$correct_fingerprint" vault/box
  fail "recovery-key export accepted a mismatched fingerprint"
fi
zfs set "$fingerprint_property=$correct_fingerprint" vault/box
grep -Fq 'does not match' /tmp/nas-storage-mismatch.log
[[ ! -e /tmp/nas-storage-mismatch.key ]] || fail "fingerprint mismatch left a recovery key file"
pass "recovery-key export checks the managed fingerprint before writing"

log "Reject standalone ZFS mutations while another operation owns the appliance flock"
retry_on_operation_busy nas-operation-run --action zfs-test-holder --class runtime -- bash -eu -s <<'TEST_FLOCK'
  unset NAS_OPERATION_COORDINATION_TOKEN
  for name in lock create-volume export-recovery-key; do
    args=()
    if [[ "$name" == export-recovery-key ]]; then
      args=(/tmp/nas-storage-busy.key)
    fi
    set +e
    nas-storage "$name" "${args[@]}" </dev/null
    rc=$?
    set -e
    [[ "$rc" == 75 ]]
  done
TEST_FLOCK
[[ ! -e /tmp/nas-storage-busy.key ]]
systemctl is-active --quiet nas-protected-services.target
nas-storage mount-check
pass "ZFS command contention leaves the running stack and recovery output intact"

log "Lock the dataset and prove reactivation restores it"
wait_reconciliation_idle
# A visited snapshot is a mount of its own, which must not keep the dataset open.
zfs snapshot vault/box@vm-visited
curl --silent --show-error --fail --max-time 60 --unix-socket /run/nas-old-versions/http.sock --output /dev/null \
  -H 'Remote-User: akadmin' -H 'Remote-Groups: nas_admin' 'http://localhost/versions/?at=vm-visited'
findmnt --types zfs --noheadings --output SOURCE | grep -Fx 'vault/box@vm-visited' >/dev/null || fail "the snapshot was not visited"
retry_on_operation_busy run_as_admin nas-storage lock
wait_inactive nas-protected-services.target
wait_inactive nas-managed-services-dirty.path
wait_inactive nas-managed-services-reconcile.path
wait_inactive nas-storage-mount-guard.service
wait_inactive nas-storage-unlock.service
[[ "$(zfs get -H -o value keystatus vault/box)" == "unavailable" ]]
[[ "$(zfs get -H -o value mounted vault/box)" == "no" ]]
[[ ! -e /run/nas-secrets/storage/key ]]
[[ "$(zfs get -H -o value keystatus vault/media/private)" == unavailable ]] || fail "the lock keeps the key of an existing dataset"
[[ -z "$(findmnt --noheadings --types zfs || true)" ]] || fail "the lock left a dataset mounted"

log "Check health when the locked pool is not imported"
zpool export vault
doctor_status=0
nas-doctor --json > /tmp/nas-locked-doctor.json || doctor_status=$?
((doctor_status <= 2)) || fail "nas-doctor did not produce a report"
jq -e '
  [.checks[] | select(.id | IN("storage.pools", "storage.dataset", "storage.encryption"))]
  | length == 3 and all(.status == "info")
' /tmp/nas-locked-doctor.json || fail "the doctor flags the locked storage as unhealthy"
zpool import -N vault
pass "health reports the unimported pool as waiting for unlock"

# The lock stops Caddy and Authentik with the protected services. The browser can
# unlock the NAS only if they come back, and then they may serve nothing else.
for unit in caddy.service authentik.service nas-authentik-proxy-outpost.service nas-unlock-api.service; do
  wait_active "$unit"
done
wait_site /shares/ '303 https://nas-test.local/unlock/'
wait_site /unlock/ '30[27] https://*'
for path in / /cockpit/ /setup/ /identity/if/user/ /identity/api/v3/core/users/ /identity/api/v3/core/users/me/; do
  [[ "$(site_response "$path")" == '303 https://nas-test.local/unlock/' ]] || \
    fail "$path is served while the NAS is locked at runtime ($(site_response "$path"))"
done
! systemctl is-active --quiet copyparty.service || fail "CopyParty runs while the NAS is locked at runtime"
pass "a runtime lock leaves only sign-in and the unlock page"

# The service refuses a line end in the password.
unlock_status="$(printf '%s' "$KEEPASS_PASSWORD" | \
  curl --silent --show-error --max-time "$(nas_vm_timeout_value secretActivation)" \
  --unix-socket /run/nas-unlock/unlock.sock --output /tmp/nas-browser-unlock.json --write-out '%{http_code}' \
  -H 'Host: nas-test.local' -H 'Origin: https://nas-test.local' -H 'Remote-User: nasadmin' \
  -H 'Remote-Groups: nas_admin' -H 'Content-Type: application/octet-stream' --data-binary @- \
  http://nas-test.local/unlock/api/activate)"
[[ "$unlock_status" == 200 ]] || {
  journalctl -b -n 120 --no-pager >&2
  fail "the browser unlock failed (HTTP $unlock_status): $(cat /tmp/nas-browser-unlock.json)"
}
jq -e '.unlocked == true and .locked == false' /tmp/nas-browser-unlock.json >/dev/null
wait_active nas-protected-services.target
nas-storage mount-check
[[ "$(zfs get -H -o value keystatus vault/box)" == "available" ]]
[[ "$(zfs get -H -o value mounted vault/box)" == "yes" ]]
wait_active nas-existing-datasets.service
[[ "$(share_source '')" == vault/media ]] || fail "the existing datasets did not come back"
unlock_exit="$(systemctl show nas-storage-unlock.service --property=ExecMainExitTimestampMonotonic --value)"
guard_start="$(systemctl show nas-storage-mount-guard.service --property=ExecMainStartTimestampMonotonic --value)"
target_start="$(systemctl show nas-protected-services.target --property=ActiveEnterTimestampMonotonic --value)"
((unlock_exit > 0 && unlock_exit <= guard_start && guard_start <= target_start)) || \
  fail "protected services started outside the unlock and mount-guard ordering"
# Nothing here starts the applications: activation has to bring them back.
wait_active copyparty.service
wait_site /shares/ '30[27] https://*'
! journalctl -b --quiet --no-pager _PID=1 --grep 'ordering cycle' | grep . || fail "systemd broke an ordering cycle"
pass "nas-storage lock and a browser unlock complete a full lock/unlock cycle"

systemctl --failed --no-legend --plain | grep -Ev '(^$|nas-health-alert@)' >/tmp/nas-encrypted-failed || true
[[ ! -s /tmp/nas-encrypted-failed ]] || { cat /tmp/nas-encrypted-failed >&2; fail "unexpected failed units remain"; }
printf '\nALL ENCRYPTED ZFS VM TESTS PASSED\n'
