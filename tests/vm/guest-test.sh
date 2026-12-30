#!/usr/bin/env bash
set -Eeuo pipefail

ZFS_DEVICE="${1:-${NAS_TEST_ZFS_DEVICE:-/dev/vdb}}"
KEEPASS_PASSWORD="${NAS_TEST_KEEPASS_PASSWORD:-nixos-nas-vm-test-password}"
PUBLIC_HOST="${NAS_TEST_PUBLIC_HOST:-nas-test.local}"
AUTHENTIK_PUBLIC_HOST="${NAS_TEST_AUTHENTIK_PUBLIC_HOST:-nas-test.local:8443}"
CONFIG_DIR="${NAS_CONFIG_DIR:-/var/lib/nas-test/repo}"
TEST_TIMEOUT="${NAS_TEST_TIMEOUT:-$(nas_vm_ordinary_wait_seconds)}"
AUTHENTIK_OUTPOST_PORT="${NAS_AUTHENTIK_OUTPOST_PORT:-1022}"
BROWSER_PORT_FORWARD_PID=""
BROWSER_PORT_FORWARD_LOG="/run/nas-browser-port-forward.log"
authz_secret_dir=""

stop_browser_port_forward() {
  local cleanup_status=0
  if [[ -n "$BROWSER_PORT_FORWARD_PID" ]] && kill -0 "$BROWSER_PORT_FORWARD_PID" >/dev/null 2>&1; then
    if nas_vm_stop_process "$BROWSER_PORT_FORWARD_PID" "$(nas_vm_kill_after_seconds)"; then
      :
    else
      cleanup_status=$?
    fi
  fi
  BROWSER_PORT_FORWARD_PID=""
  if rm -f -- "$BROWSER_PORT_FORWARD_LOG"; then
    :
  else
    local remove_status=$?
    ((cleanup_status != 0)) || cleanup_status=$remove_status
  fi
  return "$cleanup_status"
}

start_browser_port_forward() {
  local public_address public_port systemd_path systemd_root activate_path proxy_path
  if [[ ! "$AUTHENTIK_PUBLIC_HOST" =~ :([0-9]+)$ ]]; then
    return 0
  fi
  public_port="${BASH_REMATCH[1]}"
  [[ "$public_port" != 443 ]] || return 0
  # Use a different loopback address from Vaultwarden's local OIDC relay.
  public_address="${NAS_BROWSER_HOST_ADDRESS:-127.0.0.3}"
  export NAS_BROWSER_HOST_ADDRESS="$public_address"
  systemd_path="$(command -v systemctl)"
  systemd_root="$(dirname "$(dirname "$(readlink -f "$systemd_path")")")"
  activate_path="$systemd_root/bin/systemd-socket-activate"
  proxy_path="$systemd_root/lib/systemd/systemd-socket-proxyd"
  [[ -x "$activate_path" ]] || fail "systemd-socket-activate is missing at $activate_path"
  [[ -x "$proxy_path" ]] || fail "systemd-socket-proxyd is missing at $proxy_path"
  rm -f -- "$BROWSER_PORT_FORWARD_LOG"
  # The browser flow can spend several minutes in Authentik between callback
  # requests. This process is test-owned and cleaned up explicitly, so do not
  # let the proxy's idle timeout remove the listener mid-flow.
  # A client that closes early must not end the proxy: units ignore SIGPIPE by
  # default, a shell does not.
  (trap '' PIPE && exec "$activate_path" --listen "$public_address:$public_port" \
    "$proxy_path" 127.0.0.1:443) >"$BROWSER_PORT_FORWARD_LOG" 2>&1 &
  BROWSER_PORT_FORWARD_PID=$!
  nas_vm_cleanup_add stop_browser_port_forward
  if ! wait_http "https://$AUTHENTIK_PUBLIC_HOST/identity/" --insecure \
    --resolve "$AUTHENTIK_PUBLIC_HOST:$public_address"; then
    cat "$BROWSER_PORT_FORWARD_LOG" >&2 || true
    fail "timed out waiting for browser callback HTTPS on $public_address:$public_port"
  fi
  pass "browser callback port $public_address:$public_port forwards to guest HTTPS"
}

on_error() {
  local rc=$? proxy_status callback_resolve="$AUTHENTIK_PUBLIC_HOST"
  [[ "$callback_resolve" =~ :[0-9]+$ ]] || callback_resolve+=":443"
  # Never log BASH_COMMAND: it and its arguments can contain secrets.
  local source_file="${BASH_SOURCE[1]:-${BASH_SOURCE[0]}}"
  local source_line="${BASH_LINENO[0]:-0}"
  local source_function="${FUNCNAME[1]:-main}"
  printf '\nVM validation failed with status %s at %s:%s (%s): %s\n' \
    "$rc" "$source_file" "$source_line" "$source_function" \
    "$(nas_vm_source_line "$source_file" "$source_line")" >&2
  # Cleanup removes the test-owned proxy log; report it before EXIT handlers.
  if [[ -n "$BROWSER_PORT_FORWARD_PID" ]]; then
    if kill -0 "$BROWSER_PORT_FORWARD_PID" 2>/dev/null; then
      printf 'browser callback proxy still running\n' >&2
    else
      if wait "$BROWSER_PORT_FORWARD_PID"; then
        proxy_status=0
      else
        proxy_status=$?
      fi
      printf 'browser callback proxy exit status: %s\n' "$proxy_status" >&2
    fi
    timeout --kill-after=2s 5s tail -n 200 -- "$BROWSER_PORT_FORWARD_LOG" >&2 || true
  fi
  printf 'browser callback listener diagnostics\n' >&2
  timeout --kill-after=2s 5s ss -tlnp >&2 || true
  timeout --kill-after=2s 5s curl --insecure --silent --show-error --output /dev/null \
    --write-out 'direct guest HTTPS: %{http_code}\n' --connect-timeout 2 --max-time 4 \
    --resolve "$PUBLIC_HOST:443:127.0.0.1" "https://$PUBLIC_HOST/identity/" >&2 || true
  timeout --kill-after=2s 5s curl --insecure --silent --show-error --output /dev/null \
    --write-out 'browser callback HTTPS: %{http_code}\n' --connect-timeout 2 --max-time 4 \
    --resolve "$callback_resolve:${NAS_BROWSER_HOST_ADDRESS:-127.0.0.1}" \
    "https://$AUTHENTIK_PUBLIC_HOST/identity/" >&2 || true
  systemctl --failed --no-pager >&2 || true
  journalctl -b -n 250 --no-pager >&2 || true
  zpool status >&2 || true
  exit "$rc"
}
trap on_error ERR

require_commands() {
  local missing=() command
  for command in "$@"; do
    command -v "$command" >/dev/null 2>&1 || missing+=("$command")
  done
  ((${#missing[@]} == 0)) || fail "missing commands: ${missing[*]}"
}

wait_active() {
  local unit=$1
  if ! timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
    "$TEST_TIMEOUT" bash -c "until systemctl is-active --quiet '$unit'; do sleep 2; done"; then
    systemctl status "$unit" --no-pager >&2 || true
    fail "timed out waiting for $unit to become active"
  fi
}

# The unit shows the failure of the first apply until the repeated one starts.
wait_repeated_apply() {
  local unit=nas-managed-services-reconcile.service
  if ! timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" "$TEST_TIMEOUT" bash -c \
    "until [[ \$(systemctl show '$unit' --property=ActiveState --property=Result) == \$'ActiveState=inactive\nResult=success' ]]; do sleep 2; done"; then
    systemctl status "$unit" --no-pager >&2 || true
    fail "timed out waiting for the repeated apply"
  fi
}

wait_inactive() {
  local unit=$1
  if ! timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
    "$TEST_TIMEOUT" bash -c "until ! systemctl is-active --quiet '$unit'; do sleep 2; done"; then
    systemctl status "$unit" --no-pager >&2 || true
    fail "timed out waiting for $unit to become inactive"
  fi
}

wait_invocation_stopped() {
  local unit=$1 previous=$2 current state deadline=$((SECONDS + TEST_TIMEOUT))
  [[ -n "$previous" ]] || fail "$unit had no invocation before secret stop"
  while true; do
    current="$(systemctl show "$unit" --property=InvocationID --value)"
    state="$(systemctl show "$unit" --property=ActiveState --value)"
    if [[ "$current" != "$previous" || "$state" == inactive || "$state" == failed ]]; then
      return 0
    fi
    ((SECONDS < deadline)) || {
      systemctl status "$unit" --no-pager >&2 || true
      fail "$unit retained its previous invocation after secret stop"
    }
    sleep 1
  done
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

# Nothing here may start the import itself: every apply has to do that.
wait_identity_import() {
  local deadline=$((SECONDS + TEST_TIMEOUT)) status=/var/lib/nas-control/authentik-v2-convergence.json
  while ((SECONDS < deadline)); do
    if [[ -z "$(systemctl show nas-managed-services-reconcile.service --property=Job --value)" ]] &&
      jq -e --arg settled "$(basename "$(readlink -f /run/nas-control/settled)")" \
        '.outcome == "converged" and .generation == $settled' "$status" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  cat "$status" >&2 || true
  readlink -f /run/nas-control/settled >&2 || true
  journalctl --boot --no-pager --lines=60 --unit=nas-managed-services-authentik-reconcile.service >&2
  fail "Authentik did not get the applications of the last apply"
}

wait_http() {
  local url=$1
  shift
  timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" "$TEST_TIMEOUT" bash -c \
    'until curl --fail --silent --show-error --connect-timeout 2 --max-time 10 "$@" >/dev/null; do sleep 2; done' \
    bash "$@" "$url"
}

http_code() {
  curl --silent --show-error --insecure --output /dev/null --write-out '%{http_code}' \
    --connect-timeout 3 --max-time 20 "$@"
}

assert_no_502_authentik_redirect() {
  local path=$1 description=$2 response
  response="$(curl --silent --show-error --insecure --output /dev/null \
    --write-out '%{http_code} %{redirect_url}' \
    --connect-timeout 3 --max-time 20 \
    --resolve "$PUBLIC_HOST:443:127.0.0.1" "https://$PUBLIC_HOST$path" || true)"
  case "$response" in
    301\ https://"$PUBLIC_HOST"/identity/*|302\ https://"$PUBLIC_HOST"/identity/*|303\ https://"$PUBLIC_HOST"/identity/*|307\ https://"$PUBLIC_HOST"/identity/*|308\ https://"$PUBLIC_HOST"/identity/*|301\ https://"$AUTHENTIK_PUBLIC_HOST"/identity/*|302\ https://"$AUTHENTIK_PUBLIC_HOST"/identity/*|303\ https://"$AUTHENTIK_PUBLIC_HOST"/identity/*|307\ https://"$AUTHENTIK_PUBLIC_HOST"/identity/*|308\ https://"$AUTHENTIK_PUBLIC_HOST"/identity/*)
      pass "$description redirects to Authentik ($response)"
      ;;
    *) fail "$description returned an unavailable or non-Authentik response instead of redirecting to the configured Authentik origin ($response)" ;;
  esac
}

# A missing route is no proof of protection, so 404 fails.
assert_blocked() {
  local description=$1 path=$2 response
  shift 2
  response="$(curl --silent --show-error --insecure --output /dev/null \
    --write-out '%{http_code} %{redirect_url}' --connect-timeout 3 --max-time 20 \
    --resolve "$PUBLIC_HOST:443:127.0.0.1" "$@" "https://$PUBLIC_HOST$path" || true)"
  case "$response" in
    401*|403*|30[12378]\ https://"$PUBLIC_HOST"/identity/*|30[12378]\ https://"$AUTHENTIK_PUBLIC_HOST"/identity/*)
      pass "$description $path is refused ($response)" ;;
    *) fail "$description $path got an unexpected response ($response)" ;;
  esac
}

assert_spoof_blocked() {
  assert_blocked "spoofed identity for" "$1" \
    -H 'Remote-User: akadmin' -H 'Remote-Groups: nas_admin|application.copyparty.files' \
    -H 'X-authentik-username: akadmin' -H 'X-authentik-groups: nas_admin'
}

setup_administrator() {
  local administrator
  administrator="akadmin"
  if [[ -r /var/lib/nas-setup/local-administrator.json ]]; then
    administrator="$(jq -er '.username | strings' /var/lib/nas-setup/local-administrator.json)"
  fi
  printf '%s\n' "$administrator"
}

prime_nasadmin_sudo() {
  local password
  [[ -f /var/lib/nas-test/setup/nasadmin.password ]] || return 0
  id nasadmin >/dev/null 2>&1 || return 0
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
  local administrator home
  administrator="$(setup_administrator)"
  home="$(getent passwd "$administrator" | awk -F: 'NR == 1 { print $6; exit }')"
  [[ -n "$home" ]] || fail "configured local administrator is unavailable: $administrator"
  prime_nasadmin_sudo
  runuser -u "$administrator" -- env -C / HOME="$home" PATH="$PATH" "$@"
}

# After first start completes, the wizard-created administrator (nasadmin) is
# the configured local administrator and the only account allowed to run
# mutating nas-setup commands.
run_as_nasadmin() {
  prime_nasadmin_sudo
  runuser -u nasadmin -- env -C / HOME=/tank/homes/nasadmin PATH="$PATH" "$@"
}

activate_secrets() {
  local budget=${1:-secretActivation}
  run_as_admin_with_stdin "$(nas_vm_timeout_value "$budget")" nas-secrets activate-stdin
}

# Restarted target members (for example nas-syncthing-sync) retry with exit 75
# while the worker holds the lock and take it once released. A launch during
# that window is correctly refused, so wait for them before each launch.
wait_operation_lock_idle() {
  local deadline=$((SECONDS + TEST_TIMEOUT))
  until nas-cockpit-api operations | jq -e '.active == [] and (has("error") | not)' >/dev/null; do
    ((SECONDS < deadline)) || fail "privileged operations did not go idle: $(nas-cockpit-api operations | jq -c '{active, error}')"
    sleep 2
  done
}

# Privileged operations refuse a held lock with exit 75 instead of queueing, and
# recovered sync timers can take it between an idle check and the launch. The
# refusal happens before the operation starts, so relaunching is safe.
retry_when_operation_busy() {
  local output=$1 status deadline=$((SECONDS + TEST_TIMEOUT))
  shift
  while :; do
    wait_operation_lock_idle
    status=0
    "$@" >"$output" 2>&1 || status=$?
    if ((status != 75)) || ! grep -qF 'Another privileged operation conflicts' "$output" || ((SECONDS >= deadline)); then
      break
    fi
    printf 'Relaunching after an operation-lock conflict: %s\n' "$*" >&2
  done
  cat "$output"
  return "$status"
}

# Takes the operation lock in the background until FILE is removed, and leaves
# the process in OPERATION_LOCK_HOLDER. A timer can take the lock between the
# idle check and the launch; the holder then ends at once and is launched again.
hold_operation_lock() {
  local action=$1 file=$2 output="/tmp/nas-$1.log" status deadline=$((SECONDS + TEST_TIMEOUT))
  rm -f "$file"
  while :; do
    wait_operation_lock_idle
    # shellcheck disable=SC2016  # The child expands its own argument.
    nas-operation-run --action "$action" --class runtime -- \
      sh -c 'touch "$1"; while [ -e "$1" ]; do sleep 1; done' _ "$file" >"$output" 2>&1 &
    OPERATION_LOCK_HOLDER=$!
    while [[ ! -e "$file" ]] && kill -0 "$OPERATION_LOCK_HOLDER" 2>/dev/null; do
      sleep 0.2
    done
    [[ ! -e "$file" ]] || return 0
    status=0
    wait "$OPERATION_LOCK_HOLDER" || status=$?
    OPERATION_LOCK_HOLDER=""
    if ((status != 75 || SECONDS >= deadline)); then
      cat "$output" >&2
      fail "$action could not take the operation lock (exit $status)"
    fi
    printf 'Relaunching after an operation-lock conflict: %s\n' "$action" >&2
  done
}

run_as_admin_with_stdin() {
  local timeout_seconds=$1 administrator home
  shift
  administrator="$(setup_administrator)"
  home="$(getent passwd "$administrator" | awk -F: 'NR == 1 { print $6; exit }')"
  [[ -n "$home" ]] || fail "configured local administrator is unavailable: $administrator"
  prime_nasadmin_sudo
  nas_vm_run_with_secret_stdin "$KEEPASS_PASSWORD" \
    runuser -u "$administrator" -- env -C / HOME="$home" PATH="$PATH" \
      timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" "$timeout_seconds" "$@"
}

authentik_api() {
  local method=$1 path=$2 body=${3:-}
  if [[ -n "$body" ]]; then
    curl --fail --silent --show-error --max-time 30 -X "$method" -H "Authorization: Bearer $AUTHENTIK_BOOTSTRAP_TOKEN" -H 'Content-Type: application/json' --data-binary "$body" "http://127.0.0.1:1021/identity/api/v3/$path"
  else
    curl --fail --silent --show-error --max-time 30 -X "$method" -H "Authorization: Bearer $AUTHENTIK_BOOTSTRAP_TOKEN" "http://127.0.0.1:1021/identity/api/v3/$path"
  fi
}

verify_bootstrap_authentik_proxy() {
  local provider_id setup_provider_id outpost_id code provider_response application_response group_response outpost_response
  provider_response="$(authentik_api GET 'providers/proxy/?page_size=100')" || fail 'Authentik provider API was not ready'
  provider_id="$(printf '%s' "$provider_response" | jq -er '.results[] | select(.name == "NAS Portal") | .pk')" || \
    fail 'Authentik bootstrap portal provider was not present'
  printf '%s' "$provider_response" | jq -e --arg provider "$provider_id" --arg host "https://$AUTHENTIK_PUBLIC_HOST" \
    '.results[] | select((.pk | tostring) == $provider and .external_host == $host and .mode == "forward_single")' >/dev/null || {
    printf '%s\n' "--- NAS Portal provider response (expected external_host https://$AUTHENTIK_PUBLIC_HOST, mode forward_single) ---" >&2
    printf '%s' "$provider_response" | jq '.results[] | select((.pk | tostring) == $provider)' >&2
    fail 'Authentik bootstrap portal provider has unexpected settings'
  }
  application_response="$(authentik_api GET 'core/applications/?page_size=100')" || fail 'Authentik application API was not ready'
  printf '%s' "$application_response" | jq -e --arg provider "$provider_id" --arg host "https://$AUTHENTIK_PUBLIC_HOST" \
    '.results[] | select(.slug == "nas-portal" and (.provider | tostring) == $provider and .meta_launch_url == $host)' >/dev/null || \
    fail 'Authentik bootstrap portal application was not present'
  setup_provider_id="$(printf '%s' "$provider_response" | jq -er '.results[] | select(.name == "NAS Setup") | .pk')" || \
    fail 'Authentik bootstrap setup provider was not present'
  printf '%s' "$provider_response" | jq -e --arg provider "$setup_provider_id" --arg host "https://$AUTHENTIK_PUBLIC_HOST/setup/" \
    '.results[] | select((.pk | tostring) == $provider and .external_host == $host and .mode == "forward_single")' >/dev/null || \
    fail 'Authentik bootstrap setup provider has unexpected settings'
  printf '%s' "$application_response" | jq -e --arg provider "$setup_provider_id" --arg host "https://$AUTHENTIK_PUBLIC_HOST/setup/" \
    '.results[] | select(.slug == "nas-setup" and (.provider | tostring) == $provider and .meta_launch_url == $host)' >/dev/null || \
    fail 'Authentik bootstrap setup application was not provider-backed'
  group_response="$(authentik_api GET 'core/groups/?include_users=true&page_size=100')" || fail 'Authentik group API was not ready'
  printf '%s' "$group_response" | jq -e \
    '.results[] | select(.name == "nas_admin") | (.users_obj // .users // []) | any(.username == "akadmin")' >/dev/null || \
    fail 'Authentik bootstrap administrator membership was not present'
  outpost_response="$(authentik_api GET 'outposts/instances/?page_size=100')" || fail 'Authentik outpost API was not ready'
  outpost_id="$(printf '%s' "$outpost_response" | jq -er '.results[] | select(.managed == "goauthentik.io/outposts/embedded") | .pk')" || \
    fail 'Authentik embedded outpost was not present'
  outpost_response="$(authentik_api GET "outposts/instances/$outpost_id/")" || fail 'Authentik embedded outpost API was not ready'
  printf '%s' "$outpost_response" | jq -e --arg provider "$provider_id" \
    '(.providers | map(tostring) | index($provider)) != null' >/dev/null || \
    fail 'Authentik embedded outpost was not assigned the portal provider'
  printf '%s' "$outpost_response" | jq -e --arg provider "$setup_provider_id" \
    '(.providers | map(tostring) | index($provider)) != null' >/dev/null || \
    fail 'Authentik embedded outpost was not assigned the setup provider'
  printf '%s' "$outpost_response" | jq -e \
    --arg host "https://$AUTHENTIK_PUBLIC_HOST/identity/" \
    --arg browser_host "https://$AUTHENTIK_PUBLIC_HOST/identity/" \
    '.config.authentik_host == $host and .config.authentik_host_browser == $browser_host' >/dev/null || \
    fail 'Authentik embedded outpost has unexpected host settings'
  wait_http "http://127.0.0.1:$AUTHENTIK_OUTPOST_PORT/outpost.goauthentik.io/ping" -H "Host: $PUBLIC_HOST"
  code="$(http_code -H "Host: $PUBLIC_HOST" "http://127.0.0.1:$AUTHENTIK_OUTPOST_PORT/outpost.goauthentik.io/ping" || true)"
  [[ "$code" == 204 ]] || fail "Authentik bootstrap proxy outpost did not become reachable (HTTP ${code:-none})"
  pass 'bootstrap Authentik portal provider, application, and outpost assignment are ready'
}

require_commands \
  curl findmnt firewall-cmd getent git ip jq keepassxc-cli nas-alert nas-cockpit-api nas-managed-services-control \
  nas-identity-sync nas-operation-run nas-secrets nas-setup nas-update nas-ups-init-password \
  nas-storage python3 readlink ss systemctl zfs zpool

# The desired-state authority lives on the ZFS data root. Until first-start
# storage preparation creates and mounts that pool, the seed unit is
# condition-skipped so nothing is written beneath the unmounted mountpoint.
# The read-only CLI must fail closed instead of reporting a phantom authority;
# the post-setup checks below cover the seeded authority.
if nas-managed-services-control status >/tmp/nas-locked-v2-status.json 2>/tmp/nas-locked-v2-status.err; then
  cat /tmp/nas-locked-v2-status.json >&2 || true
  fail "Managed Services V2 authority was reported before the ZFS data root was mounted"
fi
if [[ -s /tmp/nas-locked-v2-status.json ]] ||
  ! grep -Fq 'unable to read the desired authority' /tmp/nas-locked-v2-status.err; then
  cat /tmp/nas-locked-v2-status.json >&2 || true
  cat /tmp/nas-locked-v2-status.err >&2 || true
  fail "locked Managed Services V2 status did not fail closed on the missing authority"
fi
[[ ! -e /var/lib/nas-control/services ]] || \
  fail "managed services desired state was seeded onto the boot filesystem beneath the unmounted ZFS root"
pass "managed services authority stays absent until the ZFS data root is mounted"

log "Locked-state and configuration checks"
! systemctl is-active --quiet cockpit.socket || fail "stock Cockpit socket must stay inactive while locked"
wait_active nas-cockpit-sso.service
[[ -S /run/nas-cockpit-sso/ws.sock ]] || fail "Cockpit permissioned Unix listener is missing"
wait_active nas-cockpit-gate.service
[[ "$(curl --silent --output /dev/null --write-out '%{http_code}' --unix-socket /run/nas-cockpit-sso/gate.sock http://localhost/cockpit/)" == 403 ]] ||
  fail "the Cockpit gate forwards a request without a sign-in"
! ss -ltnp | grep -F 'cockpit-ws' || fail "Unauthenticated Cockpit root bridge opened a TCP listener"
! ss -tln | grep -E ':9092[[:space:]]' >/dev/null || fail "Unauthenticated root Cockpit TCP listener is exposed"
cockpit_ws_pid="$(systemctl show nas-cockpit-sso.service --property=MainPID --value)"
cockpit_bridge_pids="$(pgrep --full '/bin/\.?cockpit-bridge')" || fail "the shared Cockpit bridge is not running"
# shellcheck disable=SC2086  # one word per process
kill -KILL $cockpit_bridge_pids
cockpit_deadline=$((SECONDS + TEST_TIMEOUT))
until cockpit_new_pid="$(systemctl show nas-cockpit-sso.service --property=MainPID --value)" &&
  [[ "$cockpit_new_pid" != 0 && "$cockpit_new_pid" != "$cockpit_ws_pid" ]] &&
  pgrep --full '/bin/\.?cockpit-bridge' >/dev/null; do
  ((SECONDS < cockpit_deadline)) || fail "Cockpit did not come back after its shared bridge died"
  sleep 1
done
pass "a dead Cockpit bridge restarts the shared session"
wait_active nas-first-start.service
systemctl show nas-first-start.service --property=RemainAfterExit --value | grep -x yes >/dev/null
jq -e '.schemaVersion == 2 and (.status | type == "string")' /var/lib/nas-first-start/status.json >/dev/null
systemctl restart nas-first-start.service
wait_active nas-first-start.service
jq -e '.schemaVersion == 2 and (.status | type == "string")' /var/lib/nas-first-start/status.json >/dev/null
pass "first-start oneshot remains active and republishes readiness across restart"
[[ ! -e /run/nas-secrets/ready ]] || fail "runtime secrets were unexpectedly active at boot"
wait_active caddy.service
! systemctl is-active --quiet copyparty.service || fail "CopyParty must remain stopped while locked"
! systemctl start nas-cloud-sync-push.service 2>/dev/null || fail "a cloud sync task ran while the NAS was locked"
wait_active authentik.service
[[ "$(systemctl show nas-identity-bootstrap.service --property=NRestarts --value)" == 0 ]] || \
  fail "identity bootstrap retried before Authentik's default flows were ready"
wait_active nas-authentik-proxy-outpost.service
[[ ! -e /run/nas-control/effective.json ]] || fail "managed state was compiled before unlock"
systemctl start nas-managed-services-authentik-reconcile.service
[[ "$(systemctl show nas-managed-services-authentik-reconcile.service --property=ConditionResult --value)" == no ]] || \
  fail "managed Authentik projection was not condition-skipped while locked"
[[ "$(systemctl show nas-managed-services-authentik-reconcile.service --property=ExecMainStartTimestampMonotonic --value)" == 0 ]] || \
  fail "managed Authentik projection executed before unlock"
[[ "$(systemctl show nas-managed-services-authentik-reconcile.service --property=ActiveState --value)" == inactive ]] || \
  fail "managed Authentik projection is not inactive while locked"
wait_http http://127.0.0.1:1021/identity/-/health/ready/
# The console shows a random password for the first login and nothing else may
# hold it. It is expired, so the first login must complete the forced change
# before the command runs.
# Expect's default timeout action falls through to wait(1), which blocks
# forever while su waits for input, so every branch terminates the child.
# Prompt patterns must start with ".*": expect's gate keeper derives a
# case-sensitive literal prefix from an inline (?i) option and would never
# evaluate the regex against PAM's capitalised prompts.
first_login_issue=/run/issue.d/90-nas-first-login.issue
[[ "$(stat -c '%a %U' "$first_login_issue")" == "600 root" ]] || fail "the first-login password is readable by others"
first_login_password="$(sed -n 's/^    //p' "$first_login_issue")"
[[ "$first_login_password" =~ ^[a-z]{16}$ ]] || fail "the console does not show a first-login password"
script -qec "agetty --show-issue" /dev/null </dev/null | \
  grep -F -f <(printf '%s\n' "$first_login_password") >/dev/null || \
  fail "the console login does not print the first-login password"
if journalctl --boot --output=json | grep -F -f <(printf '%s\n' "$first_login_password") >/dev/null; then
  fail "the journal holds the first-login password"
fi
rotated_linux_password='Rotated-VM-Password-2026'
first_login_log=/tmp/nas-first-login-test.log
rm -f -- "$first_login_log"
first_login_status=0
NAS_FIRST_LOGIN_LOG="$first_login_log" \
  NAS_FIRST_LOGIN_PASSWORD="$first_login_password" \
  NAS_ROTATED_PASSWORD="$rotated_linux_password" \
  expect <<'EXPECT_FIRST_LOGIN' || first_login_status=$?
set timeout 60
log_user 0
log_file -a $env(NAS_FIRST_LOGIN_LOG)
proc end_login {message} {
  puts stderr "first login: $message"
  catch {exec kill -KILL [exp_pid]}
  catch {wait}
  exit 99
}
spawn runuser -u admin -- su - akadmin -c {test "$(id -un)" = akadmin}
set prompts 0
set rotated 0
expect {
  -re {.*[Rr]etype new [Pp]assword:} {
    incr prompts
    if {$prompts > 12} { end_login "password change repeated prompts" }
    set rotated 1
    send "$env(NAS_ROTATED_PASSWORD)\r"
    exp_continue
  }
  -re {.*[Nn]ew [Pp]assword:} {
    incr prompts
    if {$prompts > 12} { end_login "password change repeated prompts" }
    set rotated 1
    send "$env(NAS_ROTATED_PASSWORD)\r"
    exp_continue
  }
  -re {.*[Cc]urrent [Pp]assword:} {
    incr prompts
    if {$prompts > 12} { end_login "password change repeated prompts" }
    send "$env(NAS_FIRST_LOGIN_PASSWORD)\r"
    exp_continue
  }
  -re {.*[Pp]assword:} {
    incr prompts
    if {$prompts > 12} { end_login "login repeated password prompts" }
    if {$rotated} {
      send "$env(NAS_ROTATED_PASSWORD)\r"
    } else {
      send "$env(NAS_FIRST_LOGIN_PASSWORD)\r"
    }
    exp_continue
  }
  eof {}
  timeout { end_login "timed out after $prompts prompt(s)" }
}
exit [lindex [wait] 3]
EXPECT_FIRST_LOGIN
if ((first_login_status != 0)); then
  tail -n 40 -- "$first_login_log" >&2 || true
  fail "the first-login password did not complete its forced change (status $first_login_status)"
fi
first_login_change="$(getent shadow akadmin | cut -d: -f3)"
[[ "$first_login_change" =~ ^[0-9]+$ && "$first_login_change" != 0 ]] || \
  fail "the forced first-login password change was not recorded for akadmin"
# A restart of the unit would also restart Authentik, which depends on it.
nas-setup prepare-first-login
[[ ! -e "$first_login_issue" && "$(getent shadow akadmin | cut -d: -f3)" == "$first_login_change" ]] || \
  fail "a later start replaced the password that the owner of akadmin chose"
pass "the first-login password works once and its forced change succeeds"
AUTHENTIK_BOOTSTRAP_TOKEN="$(< /run/nas-authentik/api-token)"
# This credential is created at runtime, never stored in a fixed development
# or release artifact. Read only the password and never expose the other
# private environment entries in browser logs or command arguments.
bootstrap_authentik_password="$(sed -n 's/^AUTHENTIK_BOOTSTRAP_PASSWORD=//p' /var/lib/nas-control-plane/authentik-credentials/environment)"
[[ "$bootstrap_authentik_password" =~ ^[[:xdigit:]]{48}$ ]] || fail "missing secure Authentik first-boot password"
verify_bootstrap_authentik_proxy
[[ -f /var/lib/nas-control-plane/authentik-credentials/environment ]] || fail "first-boot Authentik environment is missing"
[[ -f /var/lib/nas-control-plane/authentik-credentials/api-token ]] || fail "first-boot Authentik API token is missing"
[[ "$(readlink -f /run/nas-authentik/environment)" == "/var/lib/nas-control-plane/authentik-credentials/environment" ]] || \
  fail "Authentik did not select the first-boot environment"
wait_http http://127.0.0.1:1021/identity/-/health/ready/
root_response="$(curl --silent --show-error --insecure --output /dev/null \
  --write-out '%{http_code} %{redirect_url}' --connect-timeout 3 --max-time 20 \
  --resolve "$PUBLIC_HOST:443:127.0.0.1" "https://$PUBLIC_HOST/")"
[[ "$root_response" == "303 https://$PUBLIC_HOST/setup/" ]] || fail "first boot did not lead to setup ($root_response)"
pass "the first-boot homepage leads to setup"
assert_no_502_authentik_redirect /setup/ "first-boot setup route"
assert_no_502_authentik_redirect /cockpit "locked console route"
start_browser_port_forward
bootstrap_authz_secret_dir=$(mktemp -d /run/nas-bootstrap-authz-test.XXXXXX)
cleanup_bootstrap_authz_secrets() {
  [[ -n "${bootstrap_authz_secret_dir:-}" ]] || return 0
  rm -rf -- "$bootstrap_authz_secret_dir"
}
nas_vm_cleanup_add cleanup_bootstrap_authz_secrets
chmod 0700 "$bootstrap_authz_secret_dir"
printf '%s\n' "$bootstrap_authentik_password" > "$bootstrap_authz_secret_dir/akadmin"
chmod 0600 "$bootstrap_authz_secret_dir/akadmin"
timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
  "$(nas_vm_timeout_value browserAuthorization)" python3 /var/lib/nas-test/repo/tests/browser/authz.py \
  --origin "https://$AUTHENTIK_PUBLIC_HOST" \
  --bootstrap-only \
  --bootstrap-password-file "$bootstrap_authz_secret_dir/akadmin"
cleanup_bootstrap_authz_secrets
bootstrap_authz_secret_dir=""
pass "locked first boot runs isolated Authentik and routes browser access through the public Authentik host"

[[ -d "$CONFIG_DIR" ]] || fail "test configuration checkout is missing: $CONFIG_DIR"
json="$(nas-update --status --json)"
jq -e '.configurationDir and .currentSystem' <<<"$json" >/dev/null
pass "nas-update status reports the protected checkout"
# The test configuration declares no independent probe, so an update asks an
# administrator. No update runs, so no question is open.
jq -e '.externalProbe.configured == false and .waitsForAnswer == null' <<<"$json" >/dev/null \
  || fail "nas-update status did not report the unconfigured external probe: $json"
pass "nas-update status reports no probe and no open question"

nas-operation-run --action vm-operation-run-smoke --class runtime -- true
pass "shared operation runner executes an installed child under coordinator ownership"

log "Run the complete first-time setup GUI"
for _ in $(seq 1 60); do
  [[ -b "$ZFS_DEVICE" ]] && break
  sleep 1
done
[[ -b "$ZFS_DEVICE" ]] || fail "ZFS test disk did not appear: $ZFS_DEVICE"
keepass_database='/var/lib/nas-control-plane/nas-secrets/NAS.kdbx'
[[ ! -e "$keepass_database" ]] || fail "fresh setup unexpectedly has a KeePass database"
[[ ! -e /var/lib/nas-first-start/first-start.json ]] || fail "fresh setup unexpectedly has a prepared plan"
install -d -m 0700 -o akadmin -g users /var/lib/nas-test/setup
printf '%s\n' 'alice-vm-password' >/var/lib/nas-test/setup/alice.password
printf '%s\n' 'operator-vm-password' >/var/lib/nas-test/setup/operator.password
printf '%s\n' 'baseline-vm-password' >/var/lib/nas-test/setup/baseline.password
printf '%s\n' 'nasadmin-vm-password' >/var/lib/nas-test/setup/nasadmin.password
chown akadmin:users /var/lib/nas-test/setup/*.password
chmod 0600 /var/lib/nas-test/setup/*.password
nas_setup_path="$(readlink -f "$(command -v nas-setup)")"
[[ $nas_setup_path == /nix/store/*-nas-setup/bin/nas-setup ]] || fail "nas-setup resolves to unexpected package: $nas_setup_path"

wizard_secret_dir="$(mktemp -d /run/nas-wizard-test.XXXXXX)"
cleanup_wizard_secrets() {
  [[ -n "${wizard_secret_dir:-}" ]] || return 0
  rm -rf -- "$wizard_secret_dir"
}
nas_vm_cleanup_add cleanup_wizard_secrets
chmod 0700 "$wizard_secret_dir"
printf '%s\n' "$bootstrap_authentik_password" >"$wizard_secret_dir/akadmin"
printf '%s\n' "$KEEPASS_PASSWORD" >"$wizard_secret_dir/keepass"
cp /var/lib/nas-test/setup/nasadmin.password "$wizard_secret_dir/nasadmin"
chmod 0600 "$wizard_secret_dir/akadmin" "$wizard_secret_dir/keepass" "$wizard_secret_dir/nasadmin"
setup_sock=/run/nas-setup-api/setup.sock
setup_api=http://localhost/setup/api
if runuser -u nobody -- curl --silent --show-error --max-time 10 \
  --unix-socket "$setup_sock" "$setup_api/first-start" >/dev/null 2>&1; then
  fail "unprivileged local user reached the setup API directly"
fi
if systemd-run --collect --pipe --wait -p DynamicUser=yes -p RestrictAddressFamilies=AF_UNIX -- \
  curl --silent --show-error --max-time 10 --unix-socket "$setup_sock" "$setup_api/first-start" >/dev/null 2>&1; then
  fail "sandboxed service identity reached the setup API directly"
fi
[[ "$(curl --silent --show-error --max-time 10 -o /dev/null -w '%{http_code}' \
  --unix-socket "$setup_sock" "$setup_api/first-start/job/aaaaaaaaaaaaaaaaaaaaaaaa")" == 404 ]] || \
  fail "legacy job-id URL did not fail closed"
pass "setup API rejects local unprivileged peers and legacy job-id URLs"
first_start_phase_budget="$(nas_vm_phase_metadata "Run the complete first-time setup GUI")"
timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
  "${first_start_phase_budget#*$'\t'}" \
  python3 /var/lib/nas-test/repo/tests/browser/first-start-wizard.py \
  --origin "https://$AUTHENTIK_PUBLIC_HOST" \
  --bootstrap-password-file "$wizard_secret_dir/akadmin" \
  --keepass-password-file "$wizard_secret_dir/keepass" \
  --admin-username nasadmin \
  --admin-name 'NAS Administrator' \
  --admin-email 'nasadmin@nas-test.local' \
  --admin-password-file "$wizard_secret_dir/nasadmin" \
  --no-encrypt-storage \
  --create-plan \
  --storage-backend zfs \
  --device "$ZFS_DEVICE" \
  --job-timeout-seconds "$(nas_vm_timeout_value firstStart)"
cleanup_wizard_secrets
wizard_secret_dir=""
first_start_job="$(find /var/lib/nas-setup/jobs -maxdepth 1 -name '*.json')"
if ! jq -e '
  .status == "complete" and
  .result.storage.createdPool == true and
  .result.storage.createdDataset == true and
  .result.storage.encrypted == false and
  (.result.accounts.created | sort) == ["nasadmin"] and
  (.result.identity.administrators | index("nasadmin")) != null and
  .result.localAdministrator.username == "nasadmin"
' "$first_start_job" >/dev/null; then
  printf '%s\n' '--- first-start job report ---' >&2
  jq . "$first_start_job" >&2 || cat -- "$first_start_job" >&2
  fail "GUI first-start job report did not contain the expected storage, account, and administrator state"
fi

wait_oneshot_completed nas-managed-services-authentik-reconcile.service
[[ "$(systemctl show nas-managed-services-authentik-reconcile.service --property=ConditionResult --value)" == yes ]] || \
  fail "managed Authentik projection was skipped after secret activation"
[[ -s /var/lib/nas-control/authentik-v2-objects.json ]] || fail "managed Authentik projection did not commit its object manifest"
pass "managed Authentik projection executes after secret activation"
[[ "$(getent passwd akadmin)" == "" ]] || fail "the setup administrator was not retired after first start"
# Capability bytes must never reach backend or proxy logs.
if journalctl -u nas-setup-api --no-pager 2>/dev/null | grep -Eo '[0-9a-f]{48}' | grep . >/dev/null; then
  fail "setup capability bytes reached the backend log"
fi
if grep '/setup/api' /var/log/caddy/access.log 2>/dev/null | grep -Eo '[0-9a-f]{48}' | grep . >/dev/null; then
  fail "setup capability bytes reached the proxy log"
fi
pass "setup capability bytes are absent from backend and proxy logs"
[[ -d /var/lib/nas-control-plane/authentik ]] || fail "Authentik moved off the system control partition"
[[ -d /var/lib/nas-control-plane/postgresql ]] || fail "PostgreSQL moved off the system control partition"
[[ -f /var/lib/nas-control-plane/nas-secrets/NAS.kdbx ]] || fail "KeePassXC database moved off the system control partition"
[[ ! -e /tank/authentik && ! -e /tank/postgresql && ! -e /tank/nas-secrets ]] || \
  fail "unlock control data was copied onto the managed ZFS data partition"
! grep -q '^AUTHENTIK_BOOTSTRAP_' /var/lib/nas-control-plane/authentik-credentials/environment || \
  fail "retired Authentik bootstrap values remain in the persistent environment"
runtime_authentik_token="$(< /run/nas-authentik/api-token)"
curl --fail --silent --show-error \
  -H "Authorization: Bearer $runtime_authentik_token" \
  'http://127.0.0.1:1021/identity/api/v3/core/users/?username=akadmin' \
  | jq -e '.pagination.count == 0' >/dev/null || fail "Authenik bootstrap account still exists after setup"
curl --fail --silent --show-error \
  -H "Authorization: Bearer $runtime_authentik_token" \
  'http://127.0.0.1:1021/identity/api/v3/core/applications/?slug=nas-setup' \
  | jq -e '.pagination.count == 0' >/dev/null || fail "one-time Authentik setup application still exists after setup"
[[ "$(getent passwd nasadmin | cut -d: -f6)" == "/tank/homes/nasadmin" ]] || \
  fail "permanent administrator home is not on the ZFS data root"
[[ -d /tank/homes/nasadmin ]] || fail "permanent administrator ZFS home is missing"
[[ ! -e /home/nasadmin ]] || fail "permanent administrator data was created on the system partition"
home_filesystem="$(findmnt -n -o FSTYPE -T /tank/homes/nasadmin)" || fail "no mount found for the permanent administrator home"
[[ "$home_filesystem" == zfs ]] || fail "permanent administrator home uses $home_filesystem, expected ZFS"
administrator_login_log=/tmp/nas-administrator-login.log
rm -f -- "$administrator_login_log"
administrator_login_status=0
NAS_FIRST_LOGIN_LOG="$administrator_login_log" \
  NAS_ADMINISTRATOR_PASSWORD="nasadmin-vm-password" \
  expect <<'EXPECT_LINUX_ADMINISTRATOR' || administrator_login_status=$?
set timeout 60
log_user 0
log_file -a $env(NAS_FIRST_LOGIN_LOG)
proc end_login {message} {
  puts stderr "administrator login: $message"
  catch {exec kill -KILL [exp_pid]}
  catch {wait}
  exit 99
}
spawn runuser -u admin -- su - nasadmin -c {test "$(id -un)" = nasadmin}
set prompts 0
expect {
  -re {.*[Pp]assword:} {
    incr prompts
    if {$prompts > 3} { end_login "repeated password prompts" }
    send "$env(NAS_ADMINISTRATOR_PASSWORD)\r"
    exp_continue
  }
  eof {}
  timeout { end_login "timed out after $prompts password prompt(s)" }
}
exit [lindex [wait] 3]
EXPECT_LINUX_ADMINISTRATOR
if ((administrator_login_status != 0)); then
  tail -n 40 -- "$administrator_login_log" >&2 || true
  fail "the wizard-created administrator did not authenticate the permanent Linux account (status $administrator_login_status)"
fi
pass "the wizard-created administrator password authenticates the permanent Linux account"
printf '%s\n' "$KEEPASS_PASSWORD" |
  runuser -u nasadmin -- env HOME=/tank/homes/nasadmin keepassxc-cli db-info --quiet "$keepass_database" \
    >/dev/null
keepass_listing="$(printf '%s\n' "$KEEPASS_PASSWORD" |
  runuser -u nasadmin -- env HOME=/tank/homes/nasadmin keepassxc-cli ls --quiet --flatten \
    "$keepass_database" 'NixOS NAS')"
for required_keepass_entry in authentik-secret-key authentik-api-token state-bundle-signing-key; do
  grep -Fxq "$required_keepass_entry" <<<"$keepass_listing" || \
    fail "fresh KeePass database is missing $required_keepass_entry"
done
pass "setup created and populated the fresh KeePass database"
pass "GUI first start created the expected storage, accounts, and administrator"
# Exercise ordinary CLI account management after the GUI-created administrator is ready.
for account in operator alice baseline; do
  role=nas_users
  [[ "$account" != operator ]] || role=nas_admin
  run_as_admin nas-setup account apply --username "$account" --name "$account" \
    --email "$account@nas.local" --group "$role" --password-stdin \
    <"/var/lib/nas-test/setup/$account.password" >/dev/null
done
run_as_admin nas-setup account apply --username guest --group nas_guests >/dev/null
chown -R nasadmin:users /var/lib/nas-test/setup
nas-setup prepare-first-start --config /var/lib/nas-first-start/first-start.json \
  >/tmp/nas-first-start-status.json
if ! jq -e '.status == "complete" and .configPath == "/var/lib/nas-first-start/first-start.json"' \
  /tmp/nas-first-start-status.json >/dev/null; then
  printf '%s\n' '--- first-start status ---' >&2
  jq . /tmp/nas-first-start-status.json >&2 || cat /tmp/nas-first-start-status.json >&2
  fail "first-start status did not report complete for the configured plan"
fi
if ! nas-setup status | jq -e '
  .runtimeSecretsActive == true and
  .poolPresent == true and
  .datasetPresent == true and
  .setupState
' >/dev/null; then
  nas-setup status >&2 || true
  fail "nas-setup status did not report an active completed setup"
fi
if [[ ! -d /tank/shares/users/alice || ! -d /tank/shares/users/operator ]]; then
  find /tank/shares/users -maxdepth 1 -mindepth 1 -printf '%M %u:%g %p\n' >&2 || true
  fail "first-start did not create both expected personal share directories"
fi
if [[ "$(stat -c '%a:%U:%G' /tank/shares/users/alice)" != "2770:copyparty:copyparty" ]]; then
  stat -c '%a:%U:%G %n' /tank/shares/users/alice >&2 || true
  fail "Alice's personal share directory has unexpected ownership or mode"
fi
findmnt -n -o FSTYPE,SOURCE,TARGET /tank | grep '^zfs tank/nas /tank$' >/dev/null
nas-managed-services-control status | jq -e '.schemaVersion == 3 and (.services | length > 0)' >/dev/null
pass "nas-managed-services-control status reports the V2 authority"
nas-managed-services-control document | jq -e '.document.services | type == "object"' >/dev/null
pass "nas-managed-services-control document returns the editable YAML authority"
pass "nas-setup created storage, KeePass secrets, accounts, shares, and activated the stack"

log "Adversarial command, SQL-like input, and HTTP validation"
nas_cockpit_api="$(command -v nas-cockpit-api)"
runuser -u nobody -- "$nas_cockpit_api" --help | grep 'usage: nas-cockpit-api' >/dev/null
cockpit_api_rc=0
runuser -u nobody -- "$nas_cockpit_api" overview >/tmp/nas-cockpit-denied.out 2>/tmp/nas-cockpit-denied.err || cockpit_api_rc=$?
[[ "$cockpit_api_rc" == 1 && ! -s /tmp/nas-cockpit-denied.out ]]
grep -q 'requires Cockpit superuser escalation' /tmp/nas-cockpit-denied.err
job_probe="$(tr -d '-' </proc/sys/kernel/random/uuid | cut -c1-24)"
nas-cockpit-api first-start-job-status "$job_probe" |
  jq -e --arg job "$job_probe" '.schemaVersion == 1 and .jobId == $job and .status == "pending"' >/dev/null
cockpit_api_rc=0
printf '%s' '{"operation":"status","ignored":true}' | nas-cockpit-api source-control |
  jq -e 'has("returncode") and (.stdout | type == "string") and (.stderr | type == "string")' >/dev/null
printf '%s' '{"operation":null}' | nas-cockpit-api source-control >/tmp/nas-cockpit-invalid.out 2>/tmp/nas-cockpit-invalid.err || cockpit_api_rc=$?
[[ "$cockpit_api_rc" == 1 && ! -s /tmp/nas-cockpit-invalid.out ]]
grep -q 'operation must be a string' /tmp/nas-cockpit-invalid.err
pass "installed Cockpit API enforces root admission and preserves the CLI worker responses"
if nas-setup account disable "' OR '1'='1" >/tmp/nas-bad-account.out 2>/tmp/nas-bad-account.err; then
  fail "account command accepted an SQL-injection-shaped username"
fi
cat >/tmp/nas-bad-path-config.json <<'EOF_BAD_CONFIG'
{"schemaVersion":2,"storage":{"createPool":true,"devices":["../../dev/vdb"]}}
EOF_BAD_CONFIG
if nas-setup validate-config /tmp/nas-bad-path-config.json >/tmp/nas-bad-path.out 2>/tmp/nas-bad-path.err; then
  fail "setup accepted a traversal-shaped storage device"
fi
pass "custom hostile identifiers and traversal fail closed"

log "Cockpit ZFS rollback wrapper"
rollback_wrapper="$(find /nix/store -maxdepth 3 -type f -path '*/bin/zfs' \
  -exec grep -Il 'Created post-restore marker' {} + 2>/dev/null | head -n1)"
[[ -n "$rollback_wrapper" ]] || fail "Cockpit ZFS rollback wrapper was not found in the closure"
rollback_dataset=tank/nas/qemu-rollback
zfs destroy -r "$rollback_dataset" >/dev/null 2>&1 || true
zfs create -o mountpoint=/tank/qemu-rollback "$rollback_dataset"
printf 'before\n' >/tank/qemu-rollback/value.txt
zfs snapshot "$rollback_dataset@before"
printf 'after\n' >/tank/qemu-rollback/value.txt
"$rollback_wrapper" rollback -r "$rollback_dataset@before" >/tmp/nas-storage-wrapper.log
grep -qx 'before' /tank/qemu-rollback/value.txt
marker="$(zfs list -H -t snapshot -o name -r "$rollback_dataset" | grep '@restored-before-' | head -n1)"
[[ -n "$marker" ]] || fail "Cockpit ZFS wrapper did not create a post-restore marker"
[[ "$(zfs get -H -o value org.nixos:restore-source "$marker")" == "$rollback_dataset@before" ]] || \
  fail "post-restore marker does not record its source snapshot"
zfs destroy -r "$rollback_dataset"
pass "Cockpit ZFS rollback wrapper restores data and creates a source marker"

bash "$CONFIG_DIR/tests/vm/disks.sh" || fail "the test of the disk changes failed"
pass "a disk is tested, added to a pool, and replaced after it was pulled out"

! nas-storage lock >/tmp/nas-storage-lock-disabled.log 2>&1 || fail "nas-storage lock succeeded with encryption disabled"
grep -q 'is not encrypted' /tmp/nas-storage-lock-disabled.log
nas-storage unlock
! printf '%s\n' "$KEEPASS_PASSWORD" | run_as_nasadmin nas-storage create-volume >/tmp/nas-storage-create-disabled.log 2>&1 || \
  fail "encrypted-dataset creation replaced an existing unencrypted dataset"
grep -q 'already exists' /tmp/nas-storage-create-disabled.log || {
  cat /tmp/nas-storage-create-disabled.log >&2
  fail "encrypted-dataset refusal did not report the existing dataset"
}
! nas-ups-init-password >/tmp/nas-ups-disabled.log 2>&1 || fail "UPS password initialization succeeded while UPS support was disabled"
grep -q 'Enable nas.power.ups' /tmp/nas-ups-disabled.log
pass "the wizard's unencrypted choice is honored and cannot be changed destructively afterward"

log "Verify first-start protected services and account population"
[[ -f /run/nas-secrets/ready ]] || fail "first-start setup did not commit runtime secrets"
for unit in \
  nas-protected-services.target postgresql.service authentik-worker.service \
  authentik.service copyparty.service \
  caddy.service; do
  wait_active "$unit"
done
wait_active nas-identity-sync.timer
[[ -S /run/copyparty/http.sock ]] || fail "CopyParty Unix socket is missing"
wait_http http://127.0.0.1:1021/identity/-/health/ready/
copyparty_code="$(http_code --unix-socket /run/copyparty/http.sock http://localhost/shares/)"
case "$copyparty_code" in
  200|301|302|303|307|308|401|403) : ;;
  *) fail "CopyParty backend returned HTTP $copyparty_code" ;;
esac
nas-identity-sync status | jq -e '
  (.users | index("alice")) != null and
  (.users | index("guest")) != null and
  (.administrators | index("operator")) != null
' >/dev/null
nas-identity-sync capabilities | jq -e '
  .users[] |
  select(.id == "alice") |
  .capabilities == {} and
  .assignedApplicationCapabilities == []
' >/dev/null
printf '%s\n' 'alice-updated-password' |
  run_as_nasadmin nas-setup account apply --username alice --password-stdin \
    >/tmp/nas-account-password-update.json 2>/tmp/nas-account-apply.err || {
  cat /tmp/nas-account-apply.err >&2 || true
  cat /tmp/nas-account-password-update.json >&2 || true
  fail "alice password update failed"
}
jq -e '.account.updated == ["alice"]' /tmp/nas-account-password-update.json >/dev/null
run_as_nasadmin nas-setup account apply --username alice \
  --name '<img src=x onerror=document.body.dataset.nasXss=1>' \
  >/tmp/nas-account-xss-name.json
jq -e '.account.updated == ["alice"]' /tmp/nas-account-xss-name.json >/dev/null
nas-identity-sync export-account alice | jq -e '
  .active == true and
  (.groups | index("nas_users")) != null
' >/dev/null
printf '%s\n' 'temporary-password' |
  run_as_nasadmin nas-setup account apply \
    --username temporary \
    --name 'Temporary User' \
    --email temporary@nas.local \
    --group nas_users \
    --password-stdin >/tmp/nas-account-add.json
jq -e '.account.created == ["temporary"]' /tmp/nas-account-add.json >/dev/null
run_as_nasadmin nas-setup account disable temporary >/tmp/nas-account-disable.json
jq -e '.updated == ["temporary"]' /tmp/nas-account-disable.json >/dev/null
nas-identity-sync export-account temporary | jq -e '
  .active == false and
  (.groups | index("nas_disabled")) != null and
  (.groups | index("nas_admin")) == null and
  (.groups | index("nas_users")) == null
' >/dev/null
for account in post-a post-b; do
  printf '%s\n' "${account}-vm-password" |
    run_as_nasadmin nas-setup account apply \
      --username "$account" \
      --name "Post-setup ${account}" \
      --email "${account}@nas.local" \
      --password-stdin >"/tmp/nas-account-${account}.json"
  jq -e --arg account "$account" '.account.created == [$account]' "/tmp/nas-account-${account}.json" >/dev/null
  nas-identity-sync export-account "$account" | jq -e '
    .active == true and
    .groups == ["nas_users"] and
    .attributes.nasManagedBySetup == true and
    (.attributes | has("nasSyncthingDevices") | not)
  ' >/dev/null
  [[ -d "/tank/shares/users/$account" ]] || fail "personal directory was not created for $account"
done
nas-identity-sync capabilities | jq -e '
  [.users[] | select(.id == "post-a" or .id == "post-b") | .assignedApplicationCapabilities] == [[], []]
' >/dev/null
pass "core services, account apply/disable CLI, and CopyParty backend are healthy"

log "Authentik API, identity policy, and proxy authorization"
unauth_code="$(http_code http://127.0.0.1:1021/identity/api/v3/core/users/)"
case "$unauth_code" in 401|403) : ;; *) fail "Authentik API without a token returned $unauth_code" ;; esac
token="$(cat /run/nas-secrets/authentik/api-token)"
auth_code="$(http_code -H "Authorization: Bearer $token" http://127.0.0.1:1021/identity/api/v3/core/users/)"
[[ "$auth_code" == 200 ]] || fail "Authentik API token returned HTTP $auth_code"
post_a_device_home="$(mktemp -d /tmp/nas-post-a-device.XXXXXX)"
post_b_device_home="$(mktemp -d /tmp/nas-post-b-device.XXXXXX)"
HOME=/root syncthing generate --home "$post_a_device_home" >/dev/null
HOME=/root syncthing generate --home "$post_b_device_home" >/dev/null
post_a_device="$(HOME=/root syncthing device-id --home "$post_a_device_home")"
post_b_device="$(HOME=/root syncthing device-id --home "$post_b_device_home")"
rm -rf -- "$post_a_device_home" "$post_b_device_home"
[[ "$post_a_device" != "$post_b_device" ]] || fail "generated post-setup Syncthing device IDs overlap"
for account in post-a post-b; do
  account_json="$(curl --silent --show-error --fail \
    -H "Authorization: Bearer $token" \
    "http://127.0.0.1:1021/identity/api/v3/core/users/?username=$account")"
  account_pk="$(jq -er --arg account "$account" '.results[] | select(.username == $account) | .pk' \
    <<<"$account_json")"
  if [[ "$account" == post-a ]]; then
    device_id="$post_a_device"
  else
    device_id="$post_b_device"
  fi
  attributes="$(jq -c --arg account "$account" --arg id "$device_id" --arg name "$account device" '
    .results[] |
    select(.username == $account) |
    .attributes + {nasSyncthingDevices: [{deviceID: $id, name: $name, addresses: ["dynamic"]}]}
  ' <<<"$account_json")"
  curl --silent --show-error --fail \
    -X PATCH \
    -H "Authorization: Bearer $token" \
    -H 'Content-Type: application/json' \
    --data "$(jq -cn --argjson attributes "$attributes" '{attributes: $attributes}')" \
    "http://127.0.0.1:1021/identity/api/v3/core/users/$account_pk/" >/dev/null
done

nas-identity-sync status | jq -e \
  '.identityProvider == "Authentik" and .shareAuthority == "CopyParty" and (.administrators | length > 0)' >/dev/null
capabilities_json="$(nas-identity-sync capabilities)"
jq -e '.identityProvider == "Authentik" and (.users | length > 0)' <<<"$capabilities_json" >/dev/null
# Application capabilities are Authentik-owned and empty until the operator
# assigns them after V2 reconciliation (see docs/src/permissions.md); the
# default report must stay fail-closed while remaining well-formed.
jq -e '[.users[] | select(.administrator)] | length > 0' <<<"$capabilities_json" >/dev/null
jq -e '[.users[] | select(.administrator) | .capabilities] | all(. == {})' \
  <<<"$capabilities_json" >/dev/null

backend_admin="$(http_code --unix-socket /run/copyparty/http.sock \
  -H 'Remote-User: akadmin' -H 'Remote-Groups: nas_admin' \
  http://localhost/shares/admin/)"
case "$backend_admin" in 200|301|302|303|307|308) : ;; *) fail "trusted CopyParty administrator identity returned HTTP $backend_admin" ;; esac

# CopyParty creates a personal volume when it first sees the user. The folder of
# someone who never signed in must be closed to other users as well.
install -d -m 2770 -o copyparty -g copyparty /tank/shares/users/never-signed-in
install -m 0660 -o copyparty -g copyparty /dev/null /tank/shares/users/never-signed-in/private.txt
install -m 0660 -o copyparty -g copyparty /dev/null /tank/shares/admin/private.txt
# "no-folder" is an account that was created in Authentik. It gets its folder on
# the first visit, and must not take file access away from anybody else.
for expected in \
  "alice|application.copyparty.files|users/never-signed-in/private.txt|403" \
  "akadmin|nas_admin|users/never-signed-in/private.txt|200" \
  "alice|application.copyparty.files|admin/private.txt|403" \
  "akadmin|nas_admin|admin/private.txt|200" \
  "no-folder|application.copyparty.files||200" \
  "alice|application.copyparty.files||200"; do
  IFS='|' read -r backend_user backend_group backend_path expected_code <<<"$expected"
  backend_code="$(http_code --unix-socket /run/copyparty/http.sock \
    -H "Remote-User: $backend_user" -H "Remote-Groups: $backend_group" \
    "http://localhost/shares/$backend_path")"
  [[ "$backend_code" == "$expected_code" ]] \
    || fail "$backend_user got HTTP $backend_code instead of $expected_code for /shares/$backend_path"
done
[[ -d /tank/shares/users/no-folder ]] || fail "CopyParty did not create the folder of a new user"
rm -rf -- /tank/shares/users/never-signed-in /tank/shares/admin/private.txt

# A share link opens its files for everyone, and nothing else for anyone.
# CopyParty bans an address after nine refusals, so this asks for few.
copyparty_as_alice() {
  curl --silent --show-error --fail-with-body --max-time 20 --unix-socket /run/copyparty/http.sock \
    -H 'Remote-User: alice' -H 'Remote-Groups: application.copyparty.files' "$@"
}
share_code() {
  http_code --resolve "$PUBLIC_HOST:443:127.0.0.1" "${@:2}" "https://$PUBLIC_HOST/shares/s/$1"
}
printf 'shared\n' > /tank/shares/users/alice/vm-shared.txt
printf 'private\n' > /tank/shares/users/alice/vm-private.txt
chown copyparty:copyparty /tank/shares/users/alice/vm-{shared,private}.txt
for share in 'vm-open|' 'vm-password|vm-share-secret'; do
  created="$(jq -cn --arg key "${share%%|*}" --arg password "${share#*|}" \
    '{k: $key, vp: ["/shares/users/alice/vm-shared.txt"], pw: $password, exp: "", perms: ["read"]}' |
    copyparty_as_alice -H "Host: $PUBLIC_HOST" -H 'Content-Type: application/json' --data-binary @- 'http://localhost/shares/?share')"
  [[ "$created" == "created share: http"*"://$PUBLIC_HOST/shares/s/${share%%|*}/vm-shared.txt"* ]] ||
    fail "CopyParty did not create the share ${share%%|*}: $created"
done
[[ "$(share_code vm-open/vm-shared.txt)" == 200 ]] || fail "a share link does not open its file"
[[ "$(share_code vm-open/vm-private.txt -H 'Remote-User: alice' -H 'Remote-Groups: nas_admin')" == 404 ]] ||
  fail "a share link opens a file that was not shared"
[[ "$(share_code vm-password/vm-shared.txt)" == 403 ]] || fail "a share with a password opens without it"
[[ "$(share_code vm-password/vm-shared.txt --user x:vm-share-secret)" == 200 ]] || fail "a share does not take its password"
[[ "$(share_code ../.cpr/w/browser.css --path-as-is)" == 200 ]] || fail "the page of a share link has no style sheet"
# Without an earlier end, the new one takes effect at once.
copyparty_as_alice -X POST 'http://localhost/shares/?skey=vm-open&eshare=t0' >/dev/null
[[ "$(share_code vm-open/vm-shared.txt)" == 403 ]] || fail "an expired share link still opens its file"
for share in vm-open vm-password; do
  copyparty_as_alice -X POST "http://localhost/shares/?skey=$share&eshare=rm" >/dev/null
done
rm -f -- /tank/shares/users/alice/vm-{shared,private}.txt
pass "share links work without a sign-in and stay within their files"

# Older versions come from the snapshots, with the rules that CopyParty has now.
shares_dataset="$(findmnt --noheadings --output SOURCE --target /tank/shares)"
versions_page() {
  curl --silent --show-error --max-time 60 --unix-socket /run/nas-old-versions/http.sock --get \
    -H "Remote-User: $1" -H "Remote-Groups: $2" -H 'X-Forwarded-For: 192.0.2.33' \
    --data-urlencode "path=$4" --data-urlencode at=vm-versions "http://localhost/versions/$3" "${@:5}"
}
install -d -m 2770 -o copyparty -g copyparty /tank/shares/vm-docs /tank/shares/vm-docs/deep
printf 'first\n' >/tank/shares/vm-docs/deep/report.txt
printf 'private\n' >/tank/shares/admin/vm-private.txt
chown copyparty:copyparty /tank/shares/vm-docs/deep/report.txt /tank/shares/admin/vm-private.txt
zfs snapshot "$shares_dataset@vm-versions"
rm -rf -- /tank/shares/vm-docs /tank/shares/admin/vm-private.txt
wait_active nas-old-versions.service
versions_page alice application.copyparty.files "" "" | grep -F '>vm-docs/<' >/dev/null || fail "a deleted folder is missing in its snapshot"
[[ "$(versions_page alice application.copyparty.files download vm-docs/deep/report.txt)" == first ]] ||
  fail "a user cannot download a deleted file from a snapshot"
versions_page alice application.copyparty.files zip vm-docs --output /tmp/vm-docs.zip
[[ "$(python3 -c 'import sys,zipfile; print(zipfile.ZipFile(sys.argv[1]).read("vm-docs/deep/report.txt").decode(), end="")' /tmp/vm-docs.zip)" == first ]] ||
  fail "a user cannot download a deleted folder from a snapshot"
[[ "$(versions_page alice application.copyparty.files download admin/vm-private.txt --output /dev/null --write-out '%{http_code}')" == 404 ]] ||
  fail "a snapshot opens a file that CopyParty refuses"
[[ "$(versions_page akadmin nas_admin download admin/vm-private.txt)" == private ]] || fail "an administrator cannot download from a snapshot"
case "$(http_code --resolve "$PUBLIC_HOST:443:127.0.0.1" -H 'Remote-User: akadmin' -H 'Remote-Groups: nas_admin' "https://$PUBLIC_HOST/versions/")" in
  301|302|303|307|308) ;;
  *) fail "the page with older versions does not ask for a sign-in" ;;
esac
# As Sanoid does, although the page has just looked into it.
zfs destroy "$shares_dataset@vm-versions" || fail "a visited snapshot cannot be removed"
rm -f /tmp/vm-docs.zip
pass "users get deleted files and folders back from snapshots, but only what they may read now"

# The Bitwarden apps start their sign-in without a browser session. The redirect
# proves that Vaultwarden reached its Authentik provider over the public name.
wait_oneshot_completed nas-managed-services-authentik-reconcile.service
sign_in="$(curl --silent --show-error --insecure --output /dev/null --write-out '%{redirect_url}' \
  --max-time 30 --resolve "$PUBLIC_HOST:443:127.0.0.1" --get \
  --data-urlencode client_id=web --data-urlencode "redirect_uri=https://$PUBLIC_HOST/vault/sso-connector.html" \
  --data-urlencode state=vm-test --data-urlencode code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM \
  --data-urlencode code_challenge_method=S256 \
  "https://$PUBLIC_HOST/vault/identity/connect/authorize" || true)"
[[ "$sign_in" == https://"$PUBLIC_HOST"*/identity/application/o/authorize/*client_id=sso-vaultwarden* ]] \
  || fail "Vaultwarden does not offer the Authentik sign-in: ${sign_in:-no redirect}"

for protected_path in /shares/ /shares/admin/ /cockpit/ /syncthing/ /vault/admin /metrics/ /alerts/; do
  assert_blocked "unauthenticated" "$protected_path"
  assert_spoof_blocked "$protected_path"
done

# V2 routes must begin their unauthenticated flow at Authentik, rather than
# falling through to the launcher after the flow completes.
assert_no_502_authentik_redirect /cockpit/ "managed Cockpit route"
assert_no_502_authentik_redirect /shares/ "managed application route"

identity_code="$(http_code --resolve "$PUBLIC_HOST:443:127.0.0.1" "https://$PUBLIC_HOST/identity/")"
case "$identity_code" in 200|301|302|303|307|308) : ;; *) fail "public Authentik login route returned $identity_code" ;; esac

caddy_exec="$(systemctl show caddy.service --property=ExecStart --value)"
caddy_config="$(sed -nE 's/.*--config[= ]([^ ;}]+).*/\1/p' <<<"$caddy_exec" | head -n1)"
[[ -n "$caddy_config" && -r "$caddy_config" ]] || fail "could not locate generated Caddy configuration"
grep -qx 'import /etc/caddy/caddy_config' "$caddy_config"
grep -q 'request_header -Remote-User' /run/nas-control/caddy-managed.conf
grep -q 'request_header -X-Authentik-Username' /run/nas-control/caddy-managed.conf
pass "Authentik API and fail-closed proxy checks passed"
log "Authentication dependency outage stays fail-closed"
outage_sync_timers=(nas-identity-sync.timer nas-syncthing-sync.timer)
outage_resume_timers=()
for timer in "${outage_sync_timers[@]}"; do
  if systemctl is-active --quiet "$timer"; then
    outage_resume_timers+=("$timer")
  fi
done
# Cancel queued lock-contention retries as well as timers so this tests only
# the proxy boundary, not an overlapping identity reconciliation transaction.
systemctl stop "${outage_sync_timers[@]}"
systemctl stop nas-syncthing-sync.service
systemctl start nas-identity-sync.service
wait_inactive nas-identity-sync.service
outage_preserved_units=(
  nas-protected-services.target
  caddy.service
  copyparty.service
  syncthing.service
  vaultwarden.service
  victoriametrics.service
  alertmanager.service
  alertmanager-ntfy.service
)
systemctl stop --job-mode=ignore-dependencies authentik.service
wait_inactive authentik.service
for unit in "${outage_preserved_units[@]}"; do
  systemctl is-active --quiet "$unit" || fail "$unit stopped during the isolated Authentik outage"
done
auth_down_response="$(curl --silent --show-error --insecure --output /dev/null \
  --write-out '%{http_code} %{redirect_url}' --connect-timeout 3 --max-time 20 \
  --resolve "$PUBLIC_HOST:443:127.0.0.1" \
  -H 'Remote-User: akadmin' -H 'Remote-Groups: nas_admin|application.copyparty.files' \
  "https://$PUBLIC_HOST/shares/" || true)"
case "$auth_down_response" in
  401*|403*|502*|503*|504*) : ;;
  000|"") fail "protected route lost its HTTP boundary while Authentik was unavailable" ;;
  301\ https://"$PUBLIC_HOST"/identity/*|302\ https://"$PUBLIC_HOST"/identity/*|303\ https://"$PUBLIC_HOST"/identity/*|307\ https://"$PUBLIC_HOST"/identity/*|308\ https://"$PUBLIC_HOST"/identity/*|301\ https://"$AUTHENTIK_PUBLIC_HOST"/identity/*|302\ https://"$AUTHENTIK_PUBLIC_HOST"/identity/*|303\ https://"$AUTHENTIK_PUBLIC_HOST"/identity/*|307\ https://"$AUTHENTIK_PUBLIC_HOST"/identity/*|308\ https://"$AUTHENTIK_PUBLIC_HOST"/identity/*) : ;;
  *) fail "protected route returned an invalid denial response while Authentik was unavailable: $auth_down_response" ;;
esac
systemctl start authentik.service
wait_active authentik.service
wait_http http://127.0.0.1:1021/identity/-/health/live/
systemctl start nas-authentik-proxy-outpost.service
wait_active nas-authentik-proxy-outpost.service
wait_http "http://127.0.0.1:$AUTHENTIK_OUTPOST_PORT/outpost.goauthentik.io/ping" -H "Host: $PUBLIC_HOST"
for unit in "${outage_preserved_units[@]}"; do
  systemctl is-active --quiet "$unit" || fail "$unit did not survive the isolated Authentik outage"
done
if ((${#outage_resume_timers[@]})); then
  systemctl start "${outage_resume_timers[@]}"
fi
pass "protected proxy routes fail closed and recover after Authentik outage"
proxy_headers="$(curl --silent --show-error --insecure --dump-header - --output /dev/null \
  --resolve "$PUBLIC_HOST:443:127.0.0.1" "https://$PUBLIC_HOST/")"
printf '%s\n' "$proxy_headers" | grep -Ei '^X-Content-Type-Options:[[:space:]]*nosniff[[:space:]]*$' >/dev/null || fail "proxy is missing nosniff header"
printf '%s\n' "$proxy_headers" | grep -Ei '^Referrer-Policy:[[:space:]]*no-referrer[[:space:]]*$' >/dev/null || fail "proxy is missing no-referrer policy"
printf '%s\n' "$proxy_headers" | grep -Ei '^Permissions-Policy:[[:space:]]*camera=\(\), microphone=\(\), geolocation=\(\)[[:space:]]*$' >/dev/null || fail "proxy is missing restricted permissions policy"
printf '%s\n' "$proxy_headers" | grep -Ei '^Server:' >/dev/null && fail "proxy exposed a Server response header"
pass "proxy response hardening headers are present and server identity is suppressed"

log "Firewall fail-closed behavior from an independent untrusted namespace"
[[ "$(firewall-cmd --get-default-zone)" == drop ]] || fail "firewalld default zone is not fail-closed drop"
trusted_zone="${NAS_TEST_FIREWALL_ZONE:-nas-lan}"
firewall-cmd --get-active-zones | grep "^${trusted_zone}$" >/dev/null || fail "trusted NAS firewall zone is not active"
for service in ssh http https mdns; do
  firewall-cmd --zone="$trusted_zone" --query-service="$service" >/dev/null || fail "trusted zone is missing $service"
done

ip netns del nas-untrusted-test >/dev/null 2>&1 || true
ip link del nust-host >/dev/null 2>&1 || true
ip netns add nas-untrusted-test
# udev gives a new interface its lasting MAC address. A peer that has seen the first
# one keeps sending to it for up to a minute, so every pair waits for udev.
ip link add nust-host type veth peer name nust-peer
udevadm settle
ip link set nust-peer netns nas-untrusted-test
ip addr add 198.18.0.1/30 dev nust-host
ip link set nust-host up
ip netns exec nas-untrusted-test ip link set lo up
ip netns exec nas-untrusted-test ip addr add 198.18.0.2/30 dev nust-peer
ip netns exec nas-untrusted-test ip link set nust-peer up
untrusted_reaches() {
  ip netns exec nas-untrusted-test python3 -c \
    'import socket,sys; s=socket.socket(); s.settimeout(1.0); raise SystemExit(0 if s.connect_ex(("198.18.0.1", int(sys.argv[1]))) == 0 else 1)' \
    "$1"
}
for port in 22 80 443 9092 22000; do
  ! untrusted_reaches "$port" || fail "untrusted namespace reached protected TCP port $port"
done
# The same link must work once it is trusted, or the refusals above prove nothing.
firewall-cmd --zone="$trusted_zone" --add-interface=nust-host >/dev/null
for port in 22 443; do
  untrusted_reaches "$port" || fail "trusted interface cannot reach TCP port $port"
done
firewall-cmd --zone="$trusted_zone" --remove-interface=nust-host >/dev/null
ip netns del nas-untrusted-test
ip link del nust-host >/dev/null 2>&1 || true
pass "untrusted interface cannot reach SSH, HTTP(S), Cockpit, or Syncthing while the trusted zone reaches SSH and HTTPS"

log "Browser-level authorization"
authz_secret_dir=$(mktemp -d /run/nas-authz-test.XXXXXX)
cleanup_authz_secrets() {
  [[ -n "$authz_secret_dir" ]] || return 0
  rm -rf -- "$authz_secret_dir"
}
nas_vm_cleanup_add cleanup_authz_secrets
chmod 0700 "$authz_secret_dir"
printf '%s\n' operator-vm-password > "$authz_secret_dir/operator"
printf '%s\n' nasadmin-vm-password > "$authz_secret_dir/administrator"
printf '%s\n' alice-updated-password > "$authz_secret_dir/alice"
printf '%s\n' baseline-vm-password > "$authz_secret_dir/baseline"
printf '%s\n' post-a-vm-password > "$authz_secret_dir/post-a"
printf '%s\n' post-b-vm-password > "$authz_secret_dir/post-b"
chmod 0600 "$authz_secret_dir"/*
run_as_nasadmin nas-setup account apply --username alice --name 'Alice Example' \
  >/tmp/nas-account-xss-name-restore.json
timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
  "$(nas_vm_timeout_value browserAuthorization)" python3 /var/lib/nas-test/repo/tests/browser/authz.py \
   --origin "https://$AUTHENTIK_PUBLIC_HOST" \
   --administrator-password-file "$authz_secret_dir/administrator" \
  --operator-password-file "$authz_secret_dir/operator" \
  --alice-password-file "$authz_secret_dir/alice" \
  --baseline-password-file "$authz_secret_dir/baseline" \
  --post-a-password-file "$authz_secret_dir/post-a" \
  --post-b-password-file "$authz_secret_dir/post-b"
nas-identity-sync capabilities | jq -e '
  .users[] |
  select(.id == "alice") |
  .assignedApplicationCapabilities == [
    "application.copyparty.files",
    "application.syncthing.access",
    "application.vaultwarden.access"
  ]
' >/dev/null
run_as_nasadmin nas-setup account apply --username post-a --name 'Post-setup A updated' \
  >/tmp/nas-account-post-a-update.json
nas-identity-sync capabilities | jq -e '
  .users[] |
  select(.id == "post-a") |
  .assignedApplicationCapabilities == [
    "application.copyparty.files",
    "application.syncthing.access"
  ]
' >/dev/null
nas-identity-sync sync-syncthing >/tmp/nas-post-setup-syncthing.json
wait_syncthing_sync_success() {
  local deadline=$((SECONDS + TEST_TIMEOUT))
  while [[ "$(systemctl show nas-syncthing-sync.service --property=ActiveState --value)" != inactive ||
    "$(systemctl show nas-syncthing-sync.service --property=Result --value)" != success ]]; do
    ((SECONDS < deadline)) || {
      systemctl status nas-syncthing-sync.service --no-pager >&2 || true
      fail "Syncthing sync did not recover after runtime-lock contention"
    }
    sleep 1
  done
}
stop_sync_lock_holder() {
  rm -f /run/nas-vm-syncthing-lock-held
  [[ -n "${sync_lock_holder:-}" ]] || return 0
  nas_vm_stop_process "$sync_lock_holder" "$(nas_vm_kill_after_seconds)" || true
  sync_lock_holder=""
}
nas_vm_cleanup_add stop_sync_lock_holder
hold_operation_lock vm-syncthing-lock-collision /run/nas-vm-syncthing-lock-held
sync_lock_holder=$OPERATION_LOCK_HOLDER
systemctl start --no-block nas-syncthing-sync.service
sync_deadline=$((SECONDS + TEST_TIMEOUT))
while [[ "$(systemctl show nas-syncthing-sync.service --property=ExecMainStatus --value)" != 75 ]]; do
  ((SECONDS < sync_deadline)) || {
    systemctl status nas-syncthing-sync.service --no-pager >&2 || true
    fail "Syncthing sync did not retry runtime-lock contention"
  }
  sleep 1
done
rm -f /run/nas-vm-syncthing-lock-held
wait "$sync_lock_holder"
sync_lock_holder=""
wait_syncthing_sync_success
pass "scheduled Syncthing sync retries runtime-lock contention and recovers"
if [[ -f /var/lib/syncthing/.config/syncthing/apikey ]]; then
  syncthing_api_key="$(tr -d '\n' </var/lib/syncthing/.config/syncthing/apikey)"
else
  syncthing_api_key="$(sed -n 's:.*<apikey>\([^<]*\)</apikey>.*:\1:p' \
    /var/lib/syncthing/.config/syncthing/config.xml | head -n1)"
fi
[[ -n "$syncthing_api_key" ]] || fail "Syncthing API key is unavailable"
curl --silent --show-error --fail -H "X-API-Key: $syncthing_api_key" \
  http://127.0.0.1:8384/rest/config/folders >/tmp/nas-post-setup-syncthing-folders.json
syncthing_local_device="$(curl --silent --show-error --fail -H "X-API-Key: $syncthing_api_key" \
  http://127.0.0.1:8384/rest/system/status | jq -er .myID)"
jq -e --arg a "$post_a_device" --arg b "$post_b_device" --arg local "$syncthing_local_device" '
  (map(select(.id == "nas-post-a-backup")) | length) == 1 and
  (map(select(.id == "nas-post-b-backup")) | length) == 1 and
  (map(select(.id == "nas-post-a-backup"))[0] |
    .path == "/tank/shares/users/post-a/syncthing" and
    ([.devices[].deviceID] | sort) == ([$a, $local] | sort)) and
  (map(select(.id == "nas-post-b-backup"))[0] |
    .path == "/tank/shares/users/post-b/syncthing" and
    ([.devices[].deviceID] | sort) == ([$b, $local] | sort))
' /tmp/nas-post-setup-syncthing-folders.json >/dev/null ||
  fail "post-setup Syncthing folders are not isolated by user path and device"
timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
  "$(nas_vm_timeout_value browserAuthorization)" python3 /var/lib/nas-test/repo/tests/browser/authz.py \
  --origin "https://$AUTHENTIK_PUBLIC_HOST" \
  --administrator-password-file "$authz_secret_dir/administrator" \
  --syncthing-admin-only
cleanup_authz_secrets
authz_secret_dir=""
pass "Browser authorization, administrator-owned capability assignment, and Authentik user-settings flow"

log "Custom command surfaces and generated configuration"
nas-secrets status | grep -Fx 'Runtime secrets: active' >/dev/null
run_as_admin_with_stdin "$(nas_vm_ordinary_wait_seconds)" nas-secrets check-authentik-token \
  >/tmp/nas-token-status.log 2>&1 || fail "retired bootstrap token was not accepted"
grep -Fx 'Authentik bootstrap token is retired; runtime API token is separate.' \
  /tmp/nas-token-status.log >/dev/null
! run_as_admin_with_stdin "$(nas_vm_ordinary_wait_seconds)" nas-storage export-recovery-key /tmp/disabled-zfs-key \
  >/tmp/nas-storage-export-disabled.log 2>&1 || fail "ZFS recovery key unexpectedly existed while encryption was disabled"
[[ ! -e /tmp/disabled-zfs-key ]] || fail "disabled ZFS recovery-key test left an output file"
nas-managed-services-control status | jq -e '.schemaVersion == 3 and (.services | length > 0)' >/dev/null
nas-managed-services-control document | jq -e '.document.services | type == "object"' >/dev/null
! nas-managed-services-control set '../copyparty' always >/tmp/nas-service-injection.log 2>&1 || fail "path-like service identifier was accepted"
! nas-managed-services-control set 'copyparty;touch /tmp/pwned' always >>/tmp/nas-service-injection.log 2>&1 || fail "shell-like service identifier was accepted"
[[ ! -e /tmp/pwned ]] || fail "service identifier injection created an unexpected file"
! run_as_nasadmin nas-setup account apply --username '../operator' --disabled >/tmp/nas-account-injection.log 2>&1 || fail "path-like account username was accepted"
! run_as_nasadmin nas-setup account apply --username 'operator;touch /tmp/nas-account-pwned' --disabled >>/tmp/nas-account-injection.log 2>&1 || fail "shell-like account username was accepted"
[[ ! -e /tmp/nas-account-pwned ]] || fail "account username injection created an unexpected file"
nas-cockpit-api overview | jq -e '.protectedReady == true and (.services | length > 0)' >/dev/null
cloud_sync_test=/var/lib/nas-test/repo/tests/vm/cloud-sync.sh
cloud_sync_config="$(bash "$cloud_sync_test" prepare)" || fail "the cloud sync test server is unavailable"
store_cloud_sync_config() {
  printf '%s\n%s\n' "$KEEPASS_PASSWORD" "$cloud_sync_config" | run_as_admin nas-secrets set-cloud-sync-config
}
retry_when_operation_busy /tmp/nas-cloud-sync-config.log store_cloud_sync_config || fail "the cloud sync configuration was not stored"
remote_access_test() { bash "$CONFIG_DIR/tests/vm/remote-access.sh" "$@" || fail "the VPN test failed in the step $1"; }
remote_access_test servers
netbird_key="$(remote_access_test key)"
store_vpn_key() { printf '%s\n%s\n' "$KEEPASS_PASSWORD" "$2" | run_as_admin nas-secrets "$1"; }
retry_when_operation_busy /tmp/nas-netbird-key.log store_vpn_key set-netbird-setup-key "$netbird_key" || fail "the NetBird key was not stored"
retry_when_operation_busy /tmp/nas-cloud-sync-activation.log activate_secrets || fail "activation with the secrets of other services failed"
bash "$cloud_sync_test" check || fail "a cloud sync task does not behave as documented"
pass "cloud sync pushes, pulls, mirrors to an encrypted remote, and refuses a harmful mirror"

doctor_status=0
nas-doctor --json >/tmp/nas-doctor.json || doctor_status=$?
(( doctor_status <= 1 )) || { cat /tmp/nas-doctor.json >&2; fail "nas-doctor reports a critical finding"; }
jq -e '.schemaVersion >= 1 and (.checks | type == "array")' /tmp/nas-doctor.json >/dev/null
jq -e '.pool | .backend == "zfs" and .capabilities.snapshots == "zfs-snapshot" and .redundancy == "none" and
  (.disks | length == 1 and .[0].zones == "conventional")' /tmp/nas-doctor.json >/dev/null || {
  jq .pool /tmp/nas-doctor.json >&2
  fail "nas-doctor does not describe the pool"
}
nas-state authorities >/tmp/nas-state-authorities.json
jq -e '.schemaVersion >= 1 and (.authorities | length > 0)' /tmp/nas-state-authorities.json >/dev/null
rm -f /tmp/nas-qemu-state.tar.gz
nas-state export /tmp/nas-qemu-state.tar.gz --include-sensitive >/tmp/nas-state-export.json
[[ "$(stat -c '%a:%U:%G' /tmp/nas-qemu-state.tar.gz)" == "600:root:root" ]] || fail "state bundle permissions are unsafe"
wait_active nas-authentik-proxy-outpost.service
wait_http "http://127.0.0.1:$AUTHENTIK_OUTPOST_PORT/outpost.goauthentik.io/ping"
nas-state validate /tmp/nas-qemu-state.tar.gz >/tmp/nas-state-validate.json
jq -e '.schemaVersion >= 1' /tmp/nas-state-validate.json >/dev/null
nas-state diff /tmp/nas-qemu-state.tar.gz --json >/tmp/nas-state-diff.json || { cat /tmp/nas-state-diff.json >&2; fail "the state differs right after its export"; }
jq -e '.schemaVersion >= 1 and (.authorities | length > 0)' /tmp/nas-state-diff.json >/dev/null
! nas-state restore /tmp/nas-qemu-state.tar.gz --confirm-host "$PUBLIC_HOST" >/tmp/nas-state-dry-restore.log 2>&1 || \
  fail "state restore mutated without --apply"
grep -q 'Restore requires --apply' /tmp/nas-state-dry-restore.log
# The rollback of an update depends on this command.
state_drift=/var/lib/copyparty/user.d/90-vm-drift.conf
printf '# written after the export\n' >"$state_drift"
nas-state restore /tmp/nas-qemu-state.tar.gz --apply --confirm-host "$(uname -n)" --include-sensitive \
  >/tmp/nas-state-restore.json || fail "state restore failed"
[[ ! -e "$state_drift" ]] || fail "state restore kept a file that is not in the bundle"
wait_active nas-protected-services.target
wait_active authentik.service
wait_active nas-authentik-proxy-outpost.service
wait_active copyparty.service
wait_active caddy.service
rm -f /tmp/nas-qemu-state.tar.gz
pass "all custom command surfaces succeeded"

log "Backups with Hangar"
hangar_test() { bash "$CONFIG_DIR/tests/vm/hangar.sh" "$1" || fail "the backup test failed in the step $1"; }
hangar_secret_dir=$(mktemp -d /run/nas-hangar-browser.XXXXXX)
(umask 077; printf "%s\n" nasadmin-vm-password >"$hangar_secret_dir/administrator")
hangar_browser_status=0
timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
  "$(nas_vm_timeout_value browserAuthorization)" python3 "$CONFIG_DIR/tests/browser/hangar.py" \
  --origin "https://$AUTHENTIK_PUBLIC_HOST" --administrator-password-file "$hangar_secret_dir/administrator" ||
  hangar_browser_status=$?
rm -rf -- "$hangar_secret_dir"
(( hangar_browser_status == 0 )) || fail "Hangar's page cannot add a repository and a job"
hangar_test page
pass "Hangar's page adds a repository and a job through the Cockpit gate"
hangar_test set-up
hangar_test back-up
jq -e '.host.id != "" and .system.desiredRevision != "" and (.parts | length >= 4 and all(.digest != ""))' \
  /var/lib/nas-test/hangar/restored/var/lib/nas-backup/staging/recovery-set.json >/dev/null ||
  fail "the backup does not describe itself"
nas-cockpit-api overview | jq -e '.backup.rows | map(.id) | index("independent-restore") != null' >/dev/null || \
  fail "Cockpit overview does not carry the CLI backup status"
pass "two jobs store the NAS in two places, the restored data is valid, and the status reports it"
hangar_test buddy
pass "Buddy Backup pairs, keeps only encrypted data, holds what the sender removes, and opens a port on the VPNs only"

log "Unknown OCI service lifecycle"
oci_dataset=tank/nas/vm-oci-state
oci_state=/tank/vm-oci-state
oci_retained_db=/tank/vm-oci-state/app.db
oci_container=systemd-nas-v2-vm-oci-probe
oci_credential=/run/nas-secrets/vm-oci-probe/token
oci_backup_tree=/var/lib/nas-backup/vm-oci-restore
if zfs list -H -o name | grep "^$oci_dataset" >/dev/null ||
  [[ -e "$oci_state" || -e "$oci_backup_tree" || -e /run/nas-secrets/vm-oci-probe ]]; then
  fail "OCI durability fixture paths already exist; preserve and inspect the previous run"
fi
zfs create -o mountpoint="$oci_state" "$oci_dataset"
install -d -m 0700 /run/nas-secrets/vm-oci-probe
printf '%s\n' 'vm-oci-test-only-credential' >"$oci_credential"
chmod 0600 "$oci_credential"

oci_sql() {
  podman exec "$oci_container" /bin/sqlite3 -batch -bail /state/app.db "$@"
}

# Inspect a retained on-disk database without a running container or a writer.
oci_host_sql() {
  python3 - "$1" "$2" <<'OCI_HOST_SQL'
import sqlite3, sys
from contextlib import closing
with closing(sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)) as connection:
    for row in connection.execute(sys.argv[2]):
        print("|".join("" if value is None else str(value) for value in row))
OCI_HOST_SQL
}

oci_inspect() {
  podman inspect "$oci_container"
}

oci_rootless() {
  podman info --format '{{.Host.Security.Rootless}}'
}

# The loopback address on which Caddy reaches the container of an application.
oci_publication() {
  jq -er --arg service "$1" '.derived.routes[] | select(.service == $service) | "\(.target.host):\(.target.port)"' \
    /run/nas-control/effective.json
}

oci_probe() {
  podman exec "$oci_container" /bin/sh -c "$1"
}

# Changes the desired state or data of applications. A sync timer can hold the
# operation lock; that refusal comes before standard input is read.
change_applications() {
  local status errors=/tmp/nas-v2-change-errors.log deadline=$((SECONDS + TEST_TIMEOUT))
  while :; do
    status=0
    nas-managed-services-control "$@" 2>"$errors" || status=$?
    ((status != 0 && SECONDS < deadline)) || break
    grep -qF 'Another privileged operation conflicts' "$errors" || break
    sleep 2
  done
  cat "$errors" >&2
  return "$status"
}

# The first host ID of the range that a running container uses for its users
# and its groups. Podman itself is rootful; root in the container is not root here.
oci_host_ids() {
  local pid map
  pid="$(podman inspect --format '{{.State.Pid}}' "$1")" || return
  map="$(awk '{print $1, $2, $3}' "/proc/$pid/uid_map")"
  [[ "$map" == "$(awk '{print $1, $2, $3}' "/proc/$pid/gid_map")" ]] || return
  [[ "$map" =~ ^0\ ([0-9]+)\ 65536$ ]] || return
  ((BASH_REMATCH[1] >= 889192448 && BASH_REMATCH[1] + 65535 <= 1879048191)) || return
  [[ "$(stat -c %u "/proc/$pid")" == "${BASH_REMATCH[1]}" ]] || return
  printf '%s\n' "${BASH_REMATCH[1]}"
}

# Record the effective isolation of a V2 OCI app (#141).
assert_oci_isolation_profile() {
  local profile
  profile="$(oci_inspect | jq -c --arg state "$oci_state" --arg credential "$oci_credential" '
    .[0] as $c
    | {
        privileged: $c.HostConfig.Privileged,
        readonlyRootfs: $c.HostConfig.ReadonlyRootfs,
        securityOpt: ($c.HostConfig.SecurityOpt // []),
        pidMode: ($c.HostConfig.PidMode // ""),
        capAdd: ($c.HostConfig.CapAdd // []),
        networkMode: ($c.HostConfig.NetworkMode // ""),
        networks: (($c.NetworkSettings.Networks // {}) | keys),
        binds: ([$c.Mounts[] | select(.Type == "bind")
                 | {source: .Source, destination: .Destination, readonly: (.RW | not)}]
                | sort_by(.destination)),
        hostPid: ($c.State.Pid // 1)
      }
    | . as $p
    | $p + {ok: (
        ($p.privileged == false) and
        ($p.readonlyRootfs == true) and
        ($p.securityOpt | any(.[]; test("^no-new-privileges"))) and
        ((["", "private"] | index($p.pidMode)) != null) and
        ($p.capAdd == []) and
        ($p.networks == ["nas-v2-vm-oci-probe"]) and
        ($p.binds | any(. == {source: $state, destination: "/state", readonly: false})) and
        ($p.binds | any(. == {source: $credential, destination: "/run/secrets/token", readonly: true})) and
        ([$p.binds[]
          | select((.destination as $d
                    | ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf",
                       "/run/.containerenv", "/.containerenv"]
                    | index($d)) == null)]
         | length == 2) and
        ($p.hostPid != 1)
      )}
  ')" || fail "OCI inspection failed"
  [[ "$(jq -r '.ok' <<<"$profile")" == true ]] ||
    fail "OCI isolation profile drifted from the qualified baseline: $(jq -c 'del(.ok)' <<<"$profile")"
  [[ "$(oci_rootless)" == false ]] ||
    fail "OCI app is unexpectedly rootless; re-qualify the #141 isolation evidence before accepting it"
  oci_host_ids "$oci_container" >/dev/null || fail "OCI app has no range of host users of its own"
  local probes
  # The probe is expanded by the container's shell, not the guest's. Each step
  # prints a marker first so a failed probe names the check it stopped on.
  # shellcheck disable=SC2016
  if ! probes="$(oci_probe '
set -eu
printf "uid\n"
[ "$(id -u)" = 0 ]
printf "no-new-privileges\n"
[ "$(awk "/^NoNewPrivs:/ {print \$2}" /proc/1/status)" = 1 ]
printf "seccomp\n"
seccomp="$(awk "/^Seccomp:/ {print \$2}" /proc/1/status)"
[ "$seccomp" != 0 ]
printf "capabilities\n"
cap_eff="$(awk "/^CapEff:/ {print \$2}" /proc/1/status)"
[ "$cap_eff" = 0000000000000000 ]
[ "$(awk "/^CapBnd:/ {print \$2}" /proc/1/status)" = 0000000000000000 ]
printf "podman-socket\n"
[ ! -e /run/podman/podman.sock ]
printf "read-only-root\n"
! touch /etc/.nas-oci-write-probe 2>/dev/null
printf "writable-state\n"
touch /state/.nas-oci-write-probe
rm -f /state/.nas-oci-write-probe
printf "writable-tmpfs\n"
touch /tmp/.nas-oci-write-probe
rm -f /tmp/.nas-oci-write-probe
printf "ok %s %s\n" "$(id -u)" "$seccomp"
')"; then
    fail "OCI container isolation probes failed at: ${probes##*$'\n'}"
  fi
  probes="${probes%$'\n'}"
  probes="${probes##*$'\n'}"
  [[ "$probes" =~ ^ok\ 0\ [1-9][0-9]*$ ]] ||
    fail "OCI container identity or seccomp state is unexpected: $probes"
  pass "OCI app isolation recorded: container uid 0 is an unprivileged host user, no capabilities, seccomp active, no-new-privileges, read-only root, only declared bind mounts"
}

assert_oci_durable_state() {
  local expected_tasks=$1
  [[ "$(oci_sql 'PRAGMA integrity_check;')" == ok ]] || fail "OCI database integrity check failed"
  [[ "$(oci_sql 'SELECT id FROM identity;')" == vm-oci-probe ]] || fail "OCI application identity changed"
  [[ "$(oci_sql 'SELECT group_concat(task, char(44)) FROM (SELECT task FROM tasks ORDER BY task);')" == "$expected_tasks" ]] ||
    fail "OCI durable task records changed"
  [[ "$(stat -c '%u:%g:%a' "$oci_state/app.db")" == "$oci_db_metadata" ]] || fail "OCI database ownership or mode changed"
  podman inspect "$oci_container" | jq -e --arg source "$oci_credential" '
    .[0].Mounts | any(.Source == $source and .Destination == "/run/secrets/token" and .RW == false)
  ' >/dev/null || fail "OCI credential was not mounted read-only from its declared source"
  podman exec "$oci_container" cat /run/secrets/token | cmp --silent "$oci_credential" - ||
    fail "OCI credential binding changed"
}

# Removal must leave the live dataset exactly as it was: the post-snapshot task
# must survive, and the restore clone must never silently replace it.
assert_oci_retained_state() {
  [[ "$(oci_host_sql "$oci_retained_db" 'SELECT group_concat(task, char(44)) FROM (SELECT task FROM tasks ORDER BY task);')" == "task-1,task-2" ]] ||
    fail "OCI removal changed or replaced the retained authoritative dataset"
  [[ "$(stat -c '%u:%g:%a' "$oci_retained_db")" == "$oci_db_metadata" ]] ||
    fail "OCI retained database ownership or mode changed"
  [[ -f "$oci_credential" ]] || fail "OCI removal deleted the retained credential source"
  [[ "$(stat -c '%a' "$oci_credential")" == 600 ]] || fail "OCI retained credential source has unsafe permissions"
}

podman load --input /etc/nas-test/oci-vm-probe-v1.tar >/tmp/nas-v2-oci-load-v1.log
podman load --input /etc/nas-test/oci-vm-probe-v2.tar >/tmp/nas-v2-oci-load-v2.log
podman image exists localhost/nas-v2-vm-probe:v1
podman image exists localhost/nas-v2-vm-probe:v2
nas-managed-services-control document >/tmp/nas-v2-oci-original.json
oci_revision="$(jq -er .revision /tmp/nas-v2-oci-original.json)"
jq '.document
  | .storageResources["vm-oci-state"] = {
      "path": "/tank/vm-oci-state",
      "dataset": "tank/nas/vm-oci-state",
      "stateClass": "authoritative",
      "backup": {"enabled": true, "consistency": "snapshot"}
    }
  | .credentials["vm-oci-token"] = {"path": "/run/nas-secrets/vm-oci-probe/token", "required": true}
  | .services["vm-oci-probe"] = {
      "name": "VM OCI lifecycle probe",
      "enabled": true,
      "workload": {"kind": "daemon", "activation": "persistent"},
      "runtime": {
        "type": "oci",
        "image": "localhost/nas-v2-vm-probe:v1",
        "pull": "never"
      },
      "authorization": {
        "capabilities": [{"id": "access", "title": "Access VM OCI lifecycle probe"}]
      },
      "network": {"mode": "isolated", "outboundDefault": "deny"},
      "readiness": {"timeoutSeconds": 15, "intervalMilliseconds": 250,
        "probes": [{"type": "http", "url": "http://127.0.0.1:8080/"}]},
      "storage": [{"resource": "vm-oci-state", "mountPath": "/state", "access": "write"}],
      "credentials": [{"credential": "vm-oci-token", "use": "file", "mountPath": "/run/secrets/token"}],
      "sandbox": {"tmpfs": [{"path": "/tmp", "sizeBytes": 67108864}]},
      "routes": {
        "web": {
          "target": {"type": "http", "port": 8080},
          "exposure": {"type": "path", "paths": ["/vm-oci-probe/"]},
          "proxy": {"stripPrefix": "/vm-oci-probe"},
          "auth": {"mode": "identity", "capability": "access"},
          "networks": ["lan", "vm-net", "netbird"]
        }
      }
    }
  | .services["vm-oci-twin"] = {
      "name": "VM OCI application on the same container port",
      "workload": {"kind": "daemon"},
      "runtime": {"type": "oci", "image": "localhost/nas-v2-vm-probe:v2", "pull": "never"},
      "listeners": {
        "open": {"protocol": "tcp", "exposure": {"port": 18999}, "targetPort": 8080, "networks": ["lan", "vm-net", "netbird"]},
        "home": {"protocol": "tcp", "exposure": {"port": 18998}, "targetPort": 8080}
      },
      "routes": {
        "web": {
          "target": {"type": "http", "port": 8080},
          "exposure": {"type": "path", "paths": ["/vm-oci-twin/"]},
          "auth": {"mode": "identity"}
        }
      }
    }' /tmp/nas-v2-oci-original.json >/tmp/nas-v2-oci-create.json
change_applications replace-json-document - "$oci_revision" \
  </tmp/nas-v2-oci-create.json >/tmp/nas-v2-oci-create-result.json
wait_active nas-v2-vm-oci-probe.service
[[ -L /run/containers/systemd/nas-v2-vm-oci-probe.container ]] || fail "OCI Quadlet projection is missing"
[[ -L /run/containers/systemd/nas-v2-net-vm-oci-probe.network ]] || fail "OCI isolated-network projection is missing"
[[ "$(podman inspect --format '{{.ImageName}}' "$oci_container")" == localhost/nas-v2-vm-probe:v1 ]] ||
  fail "OCI service runs an unexpected image"
oci_backend="$(oci_publication vm-oci-probe)"
oci_twin_backend="$(oci_publication vm-oci-twin)"
[[ "$(podman port "$oci_container")" == "8080/tcp -> $oci_backend" ]] ||
  fail "OCI service publishes unexpected ports: $(podman port "$oci_container")"
podman network exists nas-v2-vm-oci-probe
wait_http "http://$oci_backend"
[[ "$(curl --fail --silent --show-error "http://$oci_backend")" == "nas-v2-oci-v1" ]] ||
  fail "created OCI service did not serve the v1 image"
wait_active nas-v2-vm-oci-twin.service
wait_http "http://$oci_twin_backend"
[[ "$(curl --fail --silent --show-error "http://$oci_twin_backend")" == "nas-v2-oci-v2" ]] ||
  fail "a second OCI application on the same container port is not reachable"
oci_address="$(podman inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$oci_container")"
for oci_endpoint in "$oci_backend" "$oci_address:8080"; do
  ! runuser -u nobody -- curl --silent --max-time 5 "http://$oci_endpoint" >/dev/null ||
    fail "a local user reached the OCI application at $oci_endpoint without signing in"
done
! podman exec systemd-nas-v2-vm-oci-twin /bin/wget -T 3 -q -O /dev/null "http://$oci_address:8080/" ||
  fail "one isolated OCI application reached another"
[[ -z "$(firewall-cmd --zone=trusted --list-sources)" ]] ||
  fail "Podman put a container network into the trusted zone, which bypasses the policies of the application"
oci_gateway="$(podman network inspect --format '{{(index .Subnets 0).Gateway}}' nas-v2-vm-oci-probe)"
python3 -m http.server --bind "$oci_gateway" --directory /var/empty 7777 >/dev/null 2>&1 &
oci_host_server=$!
wait_http "http://$oci_gateway:7777"
! oci_probe "/bin/wget -T 3 -q -O /dev/null http://$oci_gateway:7777/" ||
  fail "an isolated OCI application reached a port of the host"
kill "$oci_host_server"
pass "OCI applications share a container port behind Caddy, closed to each other and to local users"

# One port of the NAS leads to the home network and to the internet, as behind a
# home router. The namespace is both: a device, and a public address behind it.
# The routes cover these two addresses alone, so SSH keeps its own.
ip netns add nas-home-test
ip link add nhome-host type veth peer name nhome-peer netns nas-home-test
udevadm settle
ip addr add 10.250.0.1/30 dev nhome-host
ip link set nhome-host up
ip -n nas-home-test link set lo up
ip -n nas-home-test addr add 10.250.0.2/30 dev nhome-peer
ip -n nas-home-test addr add 9.9.9.9/32 dev lo
ip -n nas-home-test link set nhome-peer up
ip route add 9.9.9.9/32 via 10.250.0.2
namespace_reaches() {
  ip netns exec "$1" python3 -c \
    'import socket,sys; s=socket.socket(); s.settimeout(2.0); raise SystemExit(0 if s.connect_ex((sys.argv[1], int(sys.argv[2]))) == 0 else 1)' \
    "$2" "$3"
}
! namespace_reaches nas-home-test 10.250.0.1 18999 ||
  fail "an interface that nobody trusts reaches the published port of an application"
firewall-cmd --zone="$trusted_zone" --add-interface=nhome-host >/dev/null
for port in 18998 18999; do
  namespace_reaches nas-home-test 10.250.0.1 "$port" || {
    { firewall-cmd --get-active-zones; nft list table inet nas-published; podman ps; ip route; ip neigh
      journalctl -b -n 80 --no-pager -u firewalld -u NetworkManager -u 'nas-managed-services-*' -u nas-v2-vm-oci-twin; } >&2 || true
    fail "the local network does not reach the published port $port"
  }
done
ip netns exec nas-home-test python3 -m http.server --directory /var/empty 80 >/dev/null 2>&1 &
home_server=$!
wait_http http://9.9.9.9
wait_http http://10.250.0.2
wait_http http://127.0.0.1:18999
podman exec systemd-nas-v2-vm-oci-twin /bin/wget -T 5 -q -O /dev/null http://9.9.9.9/ ||
  fail "an application with the default network settings cannot reach the internet through the LAN port"
! podman exec systemd-nas-v2-vm-oci-twin /bin/wget -T 3 -q -O /dev/null http://10.250.0.2/ ||
  fail "an application without lanAccess reached a device of the local network"
podman build --pull=never --no-cache --tag localhost/nas-v2-vm-build:test - <<OCI_BUILD ||
FROM localhost/nas-v2-vm-probe:v2
RUN grep -qx 'nameserver 10.88.0.1' /etc/resolv.conf
RUN /bin/wget -T 5 -q -O /dev/null http://9.9.9.9/
RUN ! /bin/wget -T 3 -q -O /dev/null http://10.250.0.2/
RUN ! /bin/wget -T 3 -q -O /dev/null http://10.88.0.1:18999/
RUN ! /bin/wget -T 3 -q -O /dev/null http://$oci_address:8080/
OCI_BUILD
  fail "an image build does not reach exactly the internet"
podman image rm localhost/nas-v2-vm-build:test >/dev/null
kill "$home_server"
firewall-cmd --zone="$trusted_zone" --remove-interface=nhome-host >/dev/null
ip netns del nas-home-test
pass "applications and image builds reach the internet, but neither the local network nor published ports"

# A network beside the LAN, as a VPN makes it: each application is there only
# where it names the network, and the administration not at all.
ip netns add nas-net-test
ip link add nasnet0 type veth peer name nnet-peer netns nas-net-test
udevadm settle
ip addr add 10.251.0.1/30 dev nasnet0
ip link set nasnet0 up
ip -n nas-net-test link set lo up
ip -n nas-net-test addr add 10.251.0.2/30 dev nnet-peer
ip -n nas-net-test link set nnet-peer up
network_location() {
  ip netns exec nas-net-test curl --silent --show-error --insecure --max-time 20 --output /dev/null \
    --write-out '%{redirect_url}' --resolve "$PUBLIC_HOST:443:10.251.0.1" "https://$PUBLIC_HOST$1"
}
namespace_reaches nas-net-test 10.251.0.1 18999 || fail "a listener is closed on a network that it names"
for port in 22 80 1002 5353 18998; do
  ! namespace_reaches nas-net-test 10.251.0.1 "$port" || fail "port $port is open on a network that nothing opens it for"
done
start_page="$(network_location /)"
[[ "$start_page" == "https://$PUBLIC_HOST/identity/"* ]] || fail "the start page on another network leads to $start_page"
[[ "$(network_location /vm-oci-probe/)" != "$start_page" ]] || fail "a route is missing on a network that it names"
for path in /vm-oci-twin/ /cockpit/ /setup/api/first-start/resume; do
  [[ "$(network_location "$path")" == "$start_page" ]] || fail "$path answers on a network that nothing opens it for"
done
ip netns del nas-net-test
pass "a network beside the LAN reaches only what names it"
remote_access_test connected "$PUBLIC_HOST"
pass "NetBird connects and opens only what names it, and the administration only where it is enabled"
remote_access_test management "$PUBLIC_HOST" "$trusted_zone" "$(setup_administrator)"
pass "the administration closes on the LAN and stays closed only after a login over the VPN"
oci_route_code="$(http_code --resolve "$PUBLIC_HOST:443:127.0.0.1" "https://$PUBLIC_HOST/vm-oci-probe/")"
case "$oci_route_code" in
  301|302|303|307|308) ;;
  *) fail "identity-protected OCI route did not redirect to authentication (HTTP $oci_route_code)" ;;
esac
wait_identity_import
grep -F 'application.vm-oci-probe.access' /var/lib/authentik/nas-managed/nas-managed-services-v2.yaml >/dev/null
pass "unknown OCI service created with native Quadlet, route, and authorization projections"

podman exec -i "$oci_container" /bin/sh -c 'umask 077; exec /bin/sqlite3 -batch -bail /state/app.db' \
  >/tmp/nas-v2-oci-database-init.log <<'OCI_DATABASE'
PRAGMA journal_mode=WAL;
CREATE TABLE identity(id TEXT PRIMARY KEY);
INSERT INTO identity VALUES ('vm-oci-probe');
CREATE TABLE tasks(task TEXT PRIMARY KEY);
INSERT INTO tasks VALUES ('task-1');
OCI_DATABASE
oci_db_metadata="$(stat -c '%u:%g:%a' "$oci_state/app.db")"
[[ "$oci_db_metadata" == 0:0:600 ]] || fail "OCI fixture database has unexpected ownership or mode"
assert_oci_durable_state "task-1"
assert_oci_isolation_profile

oci_ids="$(oci_host_ids "$oci_container")" || fail "the OCI application has no range of host users"
oci_twin_ids="$(oci_host_ids systemd-nas-v2-vm-oci-twin)" || fail "the second OCI application has no range of host users"
[[ "$oci_ids" != "$oci_twin_ids" ]] || fail "two applications share a range of host users"
oci_pid="$(podman inspect --format '{{.State.Pid}}' "$oci_container")"
as_oci_twin() {
  setpriv --reuid "$oci_twin_ids" --regid "$oci_twin_ids" --clear-groups --no-new-privs "$@"
}
as_oci_twin test -r /etc/passwd || fail "the user of the second application cannot run the probes"
for oci_private in "$oci_state/app.db" "$oci_credential" "/proc/$oci_pid/root/state/app.db" "/proc/$oci_pid/environ"; do
  ! as_oci_twin cat "$oci_private" >/dev/null 2>&1 || fail "the user of one application reads $oci_private of another"
done
# shellcheck disable=SC2016
! as_oci_twin bash -c 'kill -0 "$1"' _ "$oci_pid" 2>/dev/null || fail "the user of one application can signal another"
! as_oci_twin curl --silent --max-time 5 --unix-socket /run/podman/podman.sock http://d/_ping >/dev/null 2>&1 ||
  fail "the user of an application reaches the Podman socket"
podman exec systemd-nas-v2-vm-oci-twin /bin/sh -c '
  [ ! -e /state ] && [ ! -e /run/secrets/token ] && [ "$(wc -l </proc/net/unix)" -le 1 ]' ||
  fail "one application sees files or sockets of another"
pass "two applications have separate host users, and neither reaches the files, credentials, processes or sockets of the other"

# A browser builds its own sandbox from a user namespace and chroot. The flags
# are those of an application with addCapabilities: [nested-sandbox].
podman exec --user 1000 systemd-nas-v2-vm-oci-twin /bin/unshare -U -r /bin/true ||
  fail "an application cannot create a nested user namespace"
run_browser() {
  timeout 90 podman run --rm --pull=never --network none --read-only --tmpfs /tmp --env HOME=/tmp \
    --env "FONTCONFIG_FILE=$(readlink -f /etc/fonts/fonts.conf)" \
    --cap-drop all "$@" --security-opt no-new-privileges \
    --uidmap "0:$oci_twin_ids:65536" --gidmap "0:$oci_twin_ids:65536" --user 1000 \
    --volume /nix/store:/nix/store:ro localhost/nas-v2-vm-probe:v2 \
    "$(readlink -f "$(command -v chromium)")" --headless --disable-gpu --user-data-dir=/tmp/profile \
    --dump-dom 'data:text/html,<p>nas-browser-sandbox' 2>/tmp/nas-v2-browser.log
}
run_browser --cap-add CAP_SYS_CHROOT | grep -F '<p>nas-browser-sandbox</p>' >/dev/null || {
  tail -n 40 /tmp/nas-v2-browser.log >&2
  fail "Chromium does not start its own sandbox in an application with nested-sandbox"
}
! run_browser >/dev/null || fail "Chromium started without nested-sandbox, so it ran without its own sandbox"
pass "Chromium keeps its own sandbox inside a container application"
oci_first_container="$(podman inspect --format '{{.Id}}' "$oci_container")"
systemctl restart nas-v2-vm-oci-probe.service
wait_active nas-v2-vm-oci-probe.service
[[ "$(podman inspect --format '{{.Id}}' "$oci_container")" != "$oci_first_container" ]] ||
  fail "OCI restart did not exercise container recreation"
assert_oci_durable_state "task-1"
pass "OCI container recreation retained identity, SQLite state, ownership, and credential binding"

# Kill the container while a client writes to the live database. The client
# reports each commit after SQLite confirmed it, so the last line on the host is
# a write that may not be lost. This is a crash of the processes, not of the host.
oci_sql 'CREATE TABLE writes(n INTEGER PRIMARY KEY, data BLOB);'
oci_acknowledged=/tmp/nas-v2-oci-acknowledged
: >"$oci_acknowledged"
(
  # The crash ends both sides of the pipe with an error.
  trap - ERR
  set +e
  {
    printf 'PRAGMA synchronous=FULL;\n'
    oci_write=0
    while oci_write=$((oci_write + 1)); echo "INSERT INTO writes VALUES($oci_write, randomblob(512)); SELECT $oci_write;"; do :; done
  } 2>/dev/null | podman exec -i "$oci_container" /bin/sqlite3 -batch -bail /state/app.db
) >"$oci_acknowledged" 2>/tmp/nas-v2-oci-writer.log &
oci_writer=$!
deadline=$((SECONDS + 60))
until (( $(wc -l <"$oci_acknowledged") >= 100 )); do
  ((SECONDS < deadline)) || { cat /tmp/nas-v2-oci-writer.log >&2; fail "the OCI database writer acknowledged no writes"; }
  sleep 0.2
done
oci_first_container="$(podman inspect --format '{{.Id}}' "$oci_container")"
podman kill --signal KILL "$oci_container" >/dev/null
wait "$oci_writer" || true
[[ -s "$oci_state/app.db-wal" ]] || fail "the crash left no write-ahead log, so it did not interrupt a live database"
oci_last_write="$(tail -n 1 "$oci_acknowledged")"
[[ "$oci_last_write" =~ ^[0-9]+$ ]] || fail "the OCI database writer reported an unexpected line: $oci_last_write"
deadline=$((SECONDS + 120))
until oci_next_container="$(podman inspect --format '{{.Id}}' "$oci_container" 2>/dev/null)" &&
  [[ "$oci_next_container" != "$oci_first_container" ]] && systemctl is-active --quiet nas-v2-vm-oci-probe.service; do
  ((SECONDS < deadline)) || fail "the killed OCI container did not start again"
  sleep 1
done
assert_oci_durable_state "task-1"
[[ "$(oci_sql "SELECT min(n) = 1 AND max(n) = count(*) AND max(n) >= $oci_last_write FROM writes;")" == 1 ]] ||
  fail "the database lost an acknowledged write or holds a gap after the crash (last acknowledged: $oci_last_write)"
pass "a container killed during live WAL writes came back with an intact database and all $oci_last_write acknowledged writes"

# An application may not start with an empty or old credential, and each place
# that reports its state names the credential, never the value.
assert_oci_credential_refused() {
  local want=$1 doctor_status=0
  ! systemctl restart nas-v2-vm-oci-probe.service 2>/tmp/nas-v2-oci-credential.log ||
    fail "the OCI application started although its credential is $want"
  ! podman container exists "$oci_container" || fail "an OCI container runs although its credential is $want"
  nas-managed-services-control status >/tmp/nas-v2-oci-credential-status.json
  nas-cockpit-api overview >/tmp/nas-v2-oci-credential-cockpit.json
  nas-doctor --json >/tmp/nas-v2-oci-credential-doctor.json || doctor_status=$?
  (( doctor_status <= 1 )) || {
    jq '.checks[] | select(.status == "critical")' /tmp/nas-v2-oci-credential-doctor.json >&2
    fail "nas-doctor reports a critical finding for a credential that is $want"
  }
  jq -e --arg want "The credential \"vm-oci-token\" is $want" '
    .services[] | select(.id == "vm-oci-probe") | .problems[0] | startswith($want)
  ' /tmp/nas-v2-oci-credential-status.json >/dev/null || fail "the status does not say that the credential is $want"
  jq -e --arg want "The credential \"vm-oci-token\" is $want" '
    .managedServices.services[] | select(.id == "vm-oci-probe") | .problems[0] | startswith($want)
  ' /tmp/nas-v2-oci-credential-cockpit.json >/dev/null || fail "Cockpit does not say that the credential is $want"
  jq -e --arg want "The credential \"vm-oci-token\" is $want" '
    .checks[] | select(.id == "services.applications") | .detail | contains($want)
  ' /tmp/nas-v2-oci-credential-doctor.json >/dev/null || fail "nas-doctor does not say that the credential is $want"
}
mv "$oci_credential" "$oci_credential.saved"
assert_oci_credential_refused missing
install -m 0600 /dev/null "$oci_credential"
assert_oci_credential_refused empty
printf '%s\n' 'vm-oci-rotated-credential' >"$oci_credential"
systemctl start nas-v2-vm-oci-probe.service
wait_active nas-v2-vm-oci-probe.service
[[ "$(podman exec "$oci_container" cat /run/secrets/token)" == vm-oci-rotated-credential ]] ||
  fail "the OCI application did not get the new value of its credential"
nas-managed-services-control status >/tmp/nas-v2-oci-credential-status.json
jq -e '.services[] | select(.id == "vm-oci-probe") | (.problems // []) | all(contains("vm-oci-token") | not)' \
  /tmp/nas-v2-oci-credential-status.json >/dev/null || fail "the status still reports the repaired credential"
! grep -rF 'vm-oci-rotated-credential' /tmp/nas-v2-oci-credential-status.json /run/nas-control >/dev/null ||
  fail "the value of a credential is in the managed state"
mv "$oci_credential.saved" "$oci_credential"
systemctl restart nas-v2-vm-oci-probe.service
wait_active nas-v2-vm-oci-probe.service
pass "an OCI application without a usable credential stays stopped, and the status, Cockpit and nas-doctor name it"

# The later restore needs data that another version of the application wrote.
systemctl start hangar-backup@nas.service || {
  journalctl --no-pager -b -u hangar-backup@nas.service -u nas-backup-tree.service >&2 || true
  fail "the backup with a live OCI database failed"
}
install -d -m 0700 "$oci_backup_tree"
restic --no-cache -r /tank/vm-hangar/main --password-file /etc/hangar/repos/main.key \
  restore latest:/run/nas-backup/tree --target "$oci_backup_tree" \
  --include "$oci_state" --include /var/lib/nas-backup/staging/recovery-set.json >/tmp/nas-v2-oci-restic-restore.log
jq -e '.applications[] | select(.id == "vm-oci-state") | .writers
  | length == 1 and .[0].application == "vm-oci-probe" and .[0].image == "localhost/nas-v2-vm-probe:v1" and (.[0].imageId | length == 64)
' "$oci_backup_tree/var/lib/nas-backup/staging/recovery-set.json" >/dev/null ||
  fail "the backup does not record which image wrote the OCI data"

# All database connections below are finite execs; stop the app as well before
# capturing its dedicated dataset. Never copy a live SQLite/WAL tree as backup.
systemctl stop nas-v2-vm-oci-probe.service
! podman container exists "$oci_container" || fail "OCI writer container survived stop before snapshot"
zfs snapshot "$oci_dataset@consistent"
systemctl start nas-v2-vm-oci-probe.service
wait_active nas-v2-vm-oci-probe.service
oci_sql "INSERT INTO tasks VALUES ('task-2');"
assert_oci_durable_state "task-1,task-2"

oci_revision="$(nas-managed-services-control document | jq -er .revision)"
jq '.services["vm-oci-probe"].runtime.image = "localhost/nas-v2-vm-probe:v2"' \
  /tmp/nas-v2-oci-create.json >/tmp/nas-v2-oci-update.json
change_applications replace-json-document - "$oci_revision" \
  </tmp/nas-v2-oci-update.json >/tmp/nas-v2-oci-update-result.json
wait_active nas-v2-vm-oci-probe.service
wait_http "http://$oci_backend"
[[ "$(curl --fail --silent --show-error "http://$oci_backend")" == "nas-v2-oci-v2" ]] ||
  fail "updated OCI service did not serve the v2 image"
pass "unknown OCI service update restarted the native runtime"
assert_oci_durable_state "task-1,task-2"

oci_revision="$(nas-managed-services-control document | jq -er .revision)"
jq '.services["vm-oci-probe"].runtime.image = "localhost/nas-v2-vm-probe:missing"' \
  /tmp/nas-v2-oci-update.json >/tmp/nas-v2-oci-failing.json
if change_applications replace-json-document - "$oci_revision" \
  </tmp/nas-v2-oci-failing.json >/tmp/nas-v2-oci-failing-result.log 2>&1; then
  fail "OCI update with a missing offline image unexpectedly succeeded"
fi
wait_oneshot_completed nas-v2-apply-failed.service
wait_repeated_apply
wait_active nas-v2-vm-oci-probe.service
[[ "$(podman inspect --format '{{.ImageName}}' "$oci_container")" == localhost/nas-v2-vm-probe:v2 ]] ||
  fail "failed OCI update did not restore the v2 image"
nas-managed-services-control document | jq -e \
  '.document.services["vm-oci-probe"].runtime.image == "localhost/nas-v2-vm-probe:v2"' >/dev/null
wait_http "http://$oci_backend"
[[ "$(curl --fail --silent --show-error "http://$oci_backend")" == "nas-v2-oci-v2" ]] ||
  fail "failed OCI update did not restore the applied v2 runtime"
pass "failed OCI update restored desired and live applied state"
assert_oci_durable_state "task-1,task-2"

oci_revision="$(nas-managed-services-control document | jq -er .revision)"
oci_applied_hash="$(cd /var/lib/nas-control/services && sha256sum ./*.yaml)"
jq '.services["vm-oci-probe"].runtime.command = ["/bin/sh", "-c", "printf started > /state/unhealthy-started; exec /bin/httpd -f -p 8080 -h /tmp"]' \
  /tmp/nas-v2-oci-update.json >/tmp/nas-v2-oci-unhealthy.json
if change_applications replace-json-document - "$oci_revision" \
  </tmp/nas-v2-oci-unhealthy.json >/tmp/nas-v2-oci-unhealthy-result.log 2>&1; then
  fail "running OCI update without a healthy HTTP endpoint unexpectedly succeeded"
fi
wait_oneshot_completed nas-v2-apply-failed.service
wait_repeated_apply
[[ "$(cat "$oci_state/unhealthy-started")" == started ]] || fail "unhealthy candidate never ran"
journalctl --boot --unit=nas-v2-ready-vm-oci-probe.service --no-pager | grep -F 'readiness timed out' >/dev/null || \
  fail "unhealthy update failed without exercising the readiness timeout"
[[ "$(cd /var/lib/nas-control/services && sha256sum ./*.yaml)" == "$oci_applied_hash" ]] || \
  fail "unhealthy OCI update did not restore exact desired bytes"
wait_active nas-v2-vm-oci-probe.service
wait_http "http://$oci_backend"
[[ "$(curl --fail --silent --show-error "http://$oci_backend")" == "nas-v2-oci-v2" ]] || \
  fail "unhealthy OCI update did not restore the last healthy runtime"
assert_oci_durable_state "task-1,task-2"
pass "readiness timeout restored exact desired bytes, healthy HTTP and durable app state"

authz_secret_dir=$(mktemp -d /run/nas-oci-authz-test.XXXXXX)
printf '%s\n' nasadmin-vm-password > "$authz_secret_dir/administrator"
printf '%s\n' baseline-vm-password > "$authz_secret_dir/baseline"
printf '%s\n' alice-updated-password > "$authz_secret_dir/alice"
chmod 0600 "$authz_secret_dir"/*
timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
  "$(nas_vm_timeout_value browserAuthorization)" python3 /var/lib/nas-test/repo/tests/browser/authz.py \
  --origin "https://$AUTHENTIK_PUBLIC_HOST" --oci-only \
  --administrator-password-file "$authz_secret_dir/administrator" \
  --baseline-password-file "$authz_secret_dir/baseline" \
  --alice-password-file "$authz_secret_dir/alice"
cleanup_authz_secrets
authz_secret_dir=""
pass "dynamic OCI route enforces administrator access, capability grants, unrelated denial and fresh-login revocation"

oci_restored_datasets() {
  zfs list -H -o name | grep "^$oci_dataset\.copy-" || true
}
! change_applications restore-data vm-oci-state "$oci_backup_tree" >/tmp/nas-v2-oci-mismatch.log 2>&1 ||
  fail "data of another application version was restored without a warning"
for oci_text in nas-v2-vm-probe:v1 nas-v2-vm-probe:v2 'belongs to another version' 'Nothing was replaced'; do
  grep -F "$oci_text" /tmp/nas-v2-oci-mismatch.log >/dev/null ||
    { cat /tmp/nas-v2-oci-mismatch.log >&2; fail "the refused restore does not say: $oci_text"; }
done
[[ -z "$(oci_restored_datasets)" ]] || fail "a refused restore made a dataset"
assert_oci_durable_state "task-1,task-2"
pass "a restore names the image of the backup and of the application before it replaces data"

# Kill a restore after it copied the files and before it finished.
cat >/run/nas-v2-slow-cp <<'OCI_SLOW_COPY'
#!/bin/sh
cp "$@"
exec sleep 600
OCI_SLOW_COPY
chmod 0700 /run/nas-v2-slow-cp
sed 's|^export NAS_V2_CP=.*|export NAS_V2_CP=/run/nas-v2-slow-cp|' \
  "$(readlink -f "$(command -v nas-managed-services-control)")" >/run/nas-v2-slow-control
grep -Fx 'export NAS_V2_CP=/run/nas-v2-slow-cp' /run/nas-v2-slow-control >/dev/null || fail "the restore has no slow copy"
wait_operation_lock_idle
bash /run/nas-v2-slow-control restore-data vm-oci-state "$oci_backup_tree" --accept-mismatch \
  >/tmp/nas-v2-oci-interrupted.log 2>&1 &
oci_restore=$!
deadline=$((SECONDS + 120))
until ls /tank/vm-oci-state.copy-*/app.db >/dev/null 2>&1; do
  ((SECONDS < deadline)) || { cat /tmp/nas-v2-oci-interrupted.log >&2; fail "the restore copied nothing"; }
  sleep 0.5
done
kill -KILL "$oci_restore"
wait "$oci_restore" || true
rm -f /run/nas-v2-slow-cp /run/nas-v2-slow-control
assert_oci_durable_state "task-1,task-2"
nas-managed-services-control review-data | jq -e --arg path "$oci_state" '
  .last | .inUse == "previous" and .applied and .previous.path == $path and (.message | contains("did not take effect"))
' >/dev/null || fail "the NAS does not say which data is in use after an interrupted restore"
pass "an interrupted restore left the previous data in use, and the NAS says so"

change_applications restore-data vm-oci-state "$oci_backup_tree" --accept-mismatch \
  >/tmp/nas-v2-oci-restored-result.json || fail "the accepted restore failed"
jq -e '.earlier.inUse == "previous" and (.earlier.message | contains("unused copy was removed"))' \
  /tmp/nas-v2-oci-restored-result.json >/dev/null || fail "the restore does not report the interrupted one"
[[ "$(oci_restored_datasets | wc -l)" == 1 ]] || fail "the copy of the interrupted restore remains"
oci_state="$(jq -er .restored.path /tmp/nas-v2-oci-restored-result.json)"
wait_active nas-v2-vm-oci-probe.service
assert_oci_durable_state "task-1"
[[ "$(oci_sql "SELECT max(n) >= $oci_last_write FROM writes;")" == 1 ]] ||
  fail "the backup of a live database lacks writes that were acknowledged before it"
nas-managed-services-control review-data | jq -e --arg path "$oci_state" '
  .last | .inUse == "restored" and .applied and .restored.path == $path
' >/dev/null || fail "the NAS does not say that the restored data is in use"
pass "a snapshot backup of a live WAL database was restored beside the present data"

# A directory that is no backup says nothing about its origin.
oci_quiesced=/tank/vm-oci-state/.zfs/snapshot/consistent
! change_applications restore-data vm-oci-state "$oci_quiesced" >/tmp/nas-v2-oci-unproven.log 2>&1 ||
  fail "data of an unknown origin was restored without a warning"
grep -F 'is not proven' /tmp/nas-v2-oci-unproven.log >/dev/null ||
  { cat /tmp/nas-v2-oci-unproven.log >&2; fail "the refused restore does not say that the origin is unknown"; }
change_applications restore-data vm-oci-state "$oci_quiesced" --accept-mismatch \
  >/tmp/nas-v2-oci-quiesced-result.json || fail "the restore of the quiesced snapshot failed"
oci_state="$(jq -er .restored.path /tmp/nas-v2-oci-quiesced-result.json)"
wait_active nas-v2-vm-oci-probe.service
assert_oci_durable_state "task-1"
nas-managed-services-control document | jq -e '
  .document.services["vm-oci-probe"].credentials == [
    {"credential": "vm-oci-token", "use": "file", "mountPath": "/run/secrets/token"}
  ]
' >/dev/null || fail "OCI restore changed the desired credential reference"
pass "OCI quiesced snapshot restored usable SQLite state without replacing identity or credentials"

# A registry offers a version that works, and one that spoils its data.
oci_registry_dir=/run/nas-vm-registry
oci_registry=127.0.0.1:5005
stop_oci_registry() {
  rm -rf -- "$oci_registry_dir" /etc/containers/registries.conf.d/nas-vm-registry.conf
  [[ -n "${oci_registry_process:-}" ]] || return 0
  nas_vm_stop_process "$oci_registry_process" "$(nas_vm_kill_after_seconds)" || true
  oci_registry_process=""
}
nas_vm_cleanup_add stop_oci_registry
install -d /etc/containers/registries.conf.d "$oci_registry_dir"
printf '[[registry]]\nlocation = "%s"\ninsecure = true\n' "$oci_registry" \
  >/etc/containers/registries.conf.d/nas-vm-registry.conf
python3 /var/lib/nas-test/repo/tests/vm/registry.py "${oci_registry##*:}" "$oci_registry_dir" \
  >/tmp/nas-v2-oci-registry.log 2>&1 &
oci_registry_process=$!
wait_http "http://$oci_registry/v2/"
podman push --quiet localhost/nas-v2-vm-probe:v2 "dir:$oci_registry_dir/1.0.0"
podman pull --quiet "$oci_registry/probe:1.0.0"
oci_revision="$(nas-managed-services-control document | jq -er .revision)"
nas-managed-services-control document | jq --arg image "$oci_registry/probe:1.0.0" \
  '.document | .services["vm-oci-probe"].runtime.image = $image' >/tmp/nas-v2-oci-registry.json
change_applications replace-json-document - "$oci_revision" \
  </tmp/nas-v2-oci-registry.json >/tmp/nas-v2-oci-registry-result.json
wait_active nas-v2-vm-oci-probe.service

podman push --quiet localhost/nas-v2-vm-probe:v1 "dir:$oci_registry_dir/1.1.0"
systemctl start nas-application-updates.service || fail "the search for application updates failed"
nas-managed-services-control status | jq -e --arg next "$oci_registry/probe:1.1.0@sha256:" '
  .services[] | select(.id == "vm-oci-probe") | .update.images[0].next | startswith($next)
' >/dev/null || fail "the status does not offer the newer image"
oci_before_update="$oci_state"
change_applications update-application vm-oci-probe >/tmp/nas-v2-oci-app-update.json ||
  fail "the application update failed"
oci_state="$(jq -er '.update.moves[0].copy.path' /tmp/nas-v2-oci-app-update.json)"
[[ "$oci_state" != "$oci_before_update" && -f "$oci_before_update/app.db" ]] ||
  fail "the updated application did not get a copy of its data"
wait_active nas-v2-vm-oci-probe.service
wait_http "http://$oci_backend"
[[ "$(curl --fail --silent --show-error "http://$oci_backend")" == nas-v2-oci-v1 ]] ||
  fail "the updated application does not run the offered image"
[[ -z "$(ls -A /run/nas-control/held)" ]] || fail "the updated application stays closed"
assert_oci_durable_state "task-1"
touch /run/nas-control/held/vm-oci-probe
[[ "$(http_code --resolve "$PUBLIC_HOST:443:127.0.0.1" "https://$PUBLIC_HOST/vm-oci-probe/")" == 503 ]] ||
  fail "Caddy does not close the route of an application during its update"
rm /run/nas-control/held/vm-oci-probe
pass "an application update runs on a copy of the data and keeps users away until it works"

podman create --name nas-vm-broken localhost/nas-v2-vm-probe:v2 >/dev/null
podman commit --quiet --change 'CMD ["/bin/sh", "-c", "echo spoiled >/state/app.db; exec /bin/sleep 600"]' \
  nas-vm-broken localhost/nas-v2-vm-probe:broken >/dev/null
podman rm nas-vm-broken >/dev/null
podman push --quiet localhost/nas-v2-vm-probe:broken "dir:$oci_registry_dir/1.2.0"
oci_datasets="$(oci_restored_datasets)"
! change_applications update-application vm-oci-probe >/tmp/nas-v2-oci-app-broken.log 2>&1 ||
  fail "an update to an image that never becomes ready succeeded"
grep -F 'the previous version returns with its data' /tmp/nas-v2-oci-app-broken.log >/dev/null ||
  { cat /tmp/nas-v2-oci-app-broken.log >&2; fail "the failed update does not say what runs now"; }
wait_active nas-v2-vm-oci-probe.service
wait_http "http://$oci_backend"
[[ "$(curl --fail --silent --show-error "http://$oci_backend")" == nas-v2-oci-v1 ]] ||
  fail "the previous version does not run after a failed update"
assert_oci_durable_state "task-1"
# The update first removed what the one before it had replaced.
oci_added="$(comm -13 <(sort <<<"$oci_datasets") <(oci_restored_datasets | sort))"
[[ -z "$oci_added" ]] ||
  { cat /tmp/nas-v2-oci-app-broken.log >&2; fail "the failed update left its copy: $oci_added"; }
[[ ! -e "$oci_before_update" ]] || fail "the data that the first update replaced remains"
[[ -z "$(ls -A /run/nas-control/held)" ]] || fail "the application stays closed after a failed update"
stop_oci_registry
pass "a failed application update returns the previous version together with its data"

# Two callers share the network of one target. Each may use one of its two ports.
link_network=nas-v2.ifc-vm-link-tool
link_document() {
  oci_revision="$(nas-managed-services-control document | jq -er .revision)"
  change_applications replace-json-document - "$oci_revision" <"$1" >/tmp/nas-v2-link-result.log 2>&1
}
link_get() {
  podman exec "systemd-nas-v2-vm-link-$1" /bin/wget -T 3 -q -O - "$2" 2>/dev/null
}
link_waits() {
  for _ in {1..20}; do
    [[ "$(link_get "$1" "$2")" != nas-v2-oci-v2 ]] || return 0
    sleep 1
  done
  return 1
}
link_address() {
  podman inspect --format "{{(index .NetworkSettings.Networks \"$link_network\").IPAddress}}" "systemd-nas-v2-vm-link-$1"
}
nas-managed-services-control document | jq -e .document >/tmp/nas-v2-link-before.json
jq 'def app: {"workload": {"kind": "daemon"}, "runtime": {"type": "oci", "image": "localhost/nas-v2-vm-probe:v2", "pull": "never"}};
  .services["vm-link-tool"] = (app + {"name": "VM link target",
      "interfaces": {"api": {"protocol": "tcp", "port": 8080}, "admin": {"protocol": "tcp", "port": 9090}}}
      | .runtime.command = ["/bin/sh", "-c", "/bin/httpd -p 9090 -h /www && exec /bin/httpd -f -p 8080 -h /www"])
  | .services["vm-link-caller"] = (app + {"name": "VM link caller", "network": {"outboundDefault": "deny"},
      "connections": [{"service": "vm-link-tool", "interface": "api"}]})
  | .services["vm-link-other"] = (app + {"name": "VM link second caller",
      "connections": [{"service": "vm-link-tool", "interface": "admin"}]})' \
  /tmp/nas-v2-link-before.json >/tmp/nas-v2-link-create.json
link_document /tmp/nas-v2-link-create.json || { cat /tmp/nas-v2-link-result.log >&2; fail "connected applications were refused"; }
for link_app in tool caller other; do wait_active "nas-v2-vm-link-$link_app.service"; done
link_waits caller http://api.vm-link-tool.internal:8080/ || fail "a declared connection does not work"
link_waits other http://admin.vm-link-tool.internal:9090/ || fail "the connection of the second caller does not work"
link_tool="$(link_address tool)" link_caller="$(link_address caller)"
! link_get caller "http://$link_tool:9090/" || fail "a caller reached a port of the target that it did not ask for"
! link_get other "http://$link_tool:8080/" || fail "a third application used the connection of another"
! link_get other "http://$link_caller:8080/" || fail "one caller reached another over the network of the target"
! link_get tool "http://$link_caller:8080/" || fail "the target reached its caller"
! podman exec systemd-nas-v2-vm-oci-twin /bin/wget -T 3 -q -O /dev/null "http://$link_tool:8080/" ||
  fail "an application without a connection reached the target"
! runuser -u nobody -- curl --silent --max-time 5 "http://$link_tool:8080/" >/dev/null ||
  fail "a local user reached an interface of an application"
[[ -z "$(podman port systemd-nas-v2-vm-link-tool)" ]] || fail "an interface opened a port of the host"
pass "a connection opens one port in one direction for one application"

for link_app in tool caller; do
  systemctl restart "nas-v2-vm-link-$link_app.service"
  wait_active "nas-v2-vm-link-$link_app.service"
  link_waits caller http://api.vm-link-tool.internal:8080/ || fail "the connection is lost after a restart of the $link_app"
done
pass "a connection survives a restart of either side"

jq 'del(.services["vm-link-tool"])' /tmp/nas-v2-link-create.json >/tmp/nas-v2-link-refused.json
! link_document /tmp/nas-v2-link-refused.json || fail "an application with callers was removed without an error"
grep -F 'does not exist: it was removed or renamed' /tmp/nas-v2-link-result.log >/dev/null || fail "the removed target is not named"
jq '.services["vm-link-tool"].enabled = false' /tmp/nas-v2-link-create.json >/tmp/nas-v2-link-refused.json
! link_document /tmp/nas-v2-link-refused.json || fail "an application with callers was turned off without an error"

jq 'del(.services["vm-link-caller"].connections)' /tmp/nas-v2-link-create.json >/tmp/nas-v2-link-revoked.json
link_document /tmp/nas-v2-link-revoked.json || fail "a connection could not be removed"
wait_active nas-v2-vm-link-caller.service
link_waits other http://admin.vm-link-tool.internal:9090/ || fail "removing one connection broke another"
! link_get caller "http://$(link_address tool):8080/" || fail "a removed connection still works"
[[ "$(nft --json list set bridge nas-connections flows | jq '[.nftables[].set.elem? // [] | .[]] | length')" == 1 ]] ||
  fail "a removed connection left a rule"

link_document /tmp/nas-v2-link-before.json || fail "the connected applications could not be removed"
wait_inactive nas-v2-vm-link-tool.service
wait_inactive nas-v2-ifc-vm-link-tool-network.service
! podman network exists "$link_network" || fail "the network of a removed interface remains"
nft list set bridge nas-connections flows >/tmp/nas-v2-link-flows || fail "the filter of the connections is gone"
! grep -F elements /tmp/nas-v2-link-flows || fail "removed applications left a connection open"
pass "a removed connection, and a removed application, leave no rule and no network"

# One application creates another from a template and manages it, and nothing else.
install -d -m 0755 /tank/vm-apps /tank/vm-apps/vm-grant-tool
jq 'def app: {"workload": {"kind": "daemon"}, "network": {"outboundDefault": "deny"},
      "runtime": {"type": "oci", "image": "localhost/nas-v2-vm-probe:v2", "pull": "never"}};
  .storageResources["vm-grant-data"] = {"path": "/tank/vm-apps/vm-grant-tool", "stateClass": "cache", "capabilities": ["read", "write"]}
  | .services["vm-grant-tool"] = (app + {"name": "VM template", "enabled": false,
      "interfaces": {"api": {"protocol": "tcp", "port": 8080}},
      "storage": [{"resource": "vm-grant-data", "mountPath": "/state", "access": "write"}]})
  | .services["vm-grant-cache"] = (app + {"name": "VM shared application", "interfaces": {"api": {"protocol": "tcp", "port": 8080}}})
  | .services["vm-grant-desk"] = (app + {"name": "VM creator", "connections": [{"service": "vm-grant-cache", "interface": "api"}],
      "grants": {"create": [{"template": "vm-grant-tool"}], "use": [{"service": "vm-grant-cache", "actions": ["inspect", "start"]}]}})' \
  /tmp/nas-v2-link-before.json >/tmp/nas-v2-grant.json
link_document /tmp/nas-v2-grant.json || { cat /tmp/nas-v2-link-result.log >&2; fail "an application with grants was refused"; }
wait_active nas-v2-vm-grant-desk.service
podman exec systemd-nas-v2-vm-grant-desk /bin/test -S /run/nas/applications.sock || fail "the creator has no socket"
! podman exec systemd-nas-v2-vm-grant-cache /bin/test -e /run/nas/applications.sock || fail "an application without grants has a socket"
grant_ids="$(oci_host_ids systemd-nas-v2-vm-grant-desk)" || fail "the creator has no host users of its own"
# A container with the users and the socket of the creator, because its image has no client.
grant_ask() {
  local status=$1 method=$2 path=$3 body=${4:-} got
  got="$(timeout "$TEST_TIMEOUT" podman run --rm --pull=never --network none --cap-drop all --security-opt no-new-privileges \
    --uidmap "0:$grant_ids:65536" --gidmap "0:$grant_ids:65536" --volume /nix/store:/nix/store:ro \
    --volume /run/nas-application-api/vm-grant-desk:/run/nas:ro --volume /tmp/nas-v2-grant-answer:/answer \
    localhost/nas-v2-vm-probe:v2 "$(readlink -f "$(command -v curl)")" --silent --output /answer/body --write-out '%{http_code}' \
    --unix-socket /run/nas/applications.sock --request "$method" --data "$body" "http://nas/v1/applications$path")"
  [[ "$got" == "$status" ]] || {
    cat /tmp/nas-v2-grant-answer/body >&2
    journalctl --no-pager --lines=30 --unit=nas-application-api@vm-grant-desk.service >&2
    fail "$method $path of the creator: status $got instead of $status"
  }
}
install -d -m 0777 /tmp/nas-v2-grant-answer
grant_started="$(podman inspect --format '{{.State.StartedAt}}' systemd-nas-v2-vm-grant-desk)"
grant_ask 200 POST "" '{"template": "vm-grant-tool", "name": "one", "title": "VM created", "resources": {"memoryMaxBytes": 134217728}}'
jq -e '.id == "vm-grant-desk--one" and .owned and .running and .interfaces[0].host == "api.vm-grant-desk--one.internal"' \
  /tmp/nas-v2-grant-answer/body >/dev/null || { cat /tmp/nas-v2-grant-answer/body >&2; fail "the creation does not run"; }
[[ -d /tank/vm-apps/vm-grant-desk--one ]] || fail "the creation has no storage of its own"
[[ "$(podman inspect --format '{{.State.StartedAt}}' systemd-nas-v2-vm-grant-desk)" == "$grant_started" ]] ||
  fail "a creation restarted its creator"
grant_get() { podman exec "systemd-nas-v2-$1" /bin/wget -T 3 -q -O - "$2" 2>/dev/null; }
grant_waits() {
  for _ in {1..20}; do
    [[ "$(grant_get "$1" "$2")" != nas-v2-oci-v2 ]] || return 0
    sleep 1
  done
  return 1
}
grant_waits vm-grant-desk http://api.vm-grant-desk--one.internal:8080/ || fail "the creator does not reach its creation"
grant_waits vm-grant-desk http://api.vm-grant-cache.internal:8080/ || fail "the creator does not reach the shared application"
grant_address="$(podman inspect --format '{{(index .NetworkSettings.Networks "nas-v2.own-vm-grant-desk").IPAddress}}' systemd-nas-v2-vm-grant-desk)"
! grant_get vm-grant-desk--one "http://$grant_address:8080/" || fail "a creation reached its creator"
grant_ask 200 POST "" '{"template": "vm-grant-tool", "name": "one"}'
grant_ask 409 POST "" '{"template": "vm-grant-tool", "name": "two"}'
grant_ask 403 POST "" '{"template": "vm-oci-probe", "name": "two"}'
grant_ask 409 PATCH /vm-grant-desk--one '{"title": "x", "resources": {"accelerators": 1}}'
grant_ask 200 GET /vm-grant-cache
grant_ask 403 POST /vm-grant-cache/stop
grant_ask 404 POST /vm-oci-probe/stop
systemctl stop nas-v2-vm-grant-cache.service
grant_ask 200 POST /vm-grant-cache/start
systemctl is-active --quiet nas-v2-vm-grant-cache.service || fail "a granted start did nothing"
grant_ask 200 POST /vm-grant-desk--one/restart
grant_ask 200 POST /vm-grant-desk--one/stop
wait_inactive nas-v2-vm-grant-desk--one.service
nas-managed-services-control document | jq -e '.document.services["vm-grant-desk--one"] | .enabled == false and .creator == "vm-grant-desk"' >/dev/null ||
  fail "a stopped creation lost its definition or its creator"
grep -hF 'vm-grant-desk: create vm-grant-tool vm-grant-desk--one' /var/lib/nas-audit/*.jsonl >/dev/null ||
  fail "the audit log does not name the creation"
link_document /tmp/nas-v2-link-before.json || fail "the applications with grants could not be removed"
wait_inactive nas-v2-own-vm-grant-desk-network.service
wait_inactive nas-application-api@vm-grant-desk.socket
rm -rf /tank/vm-apps
pass "an application creates and manages its own applications, and only those"

# A container without access to any other network signs its users in with Authentik.
jq '.services["vm-sign-in"] = {"name": "VM sign-in", "workload": {"kind": "daemon"}, "network": {"outboundDefault": "deny"},
    "runtime": {"type": "oci", "image": "localhost/nas-v2-vm-probe:v2", "pull": "never"},
    "routes": {"web": {"target": {"type": "http", "port": 8080}, "exposure": {"type": "path", "paths": ["/vm-sign-in"]}, "auth": {"mode": "upstream"}}},
    "identity": {"sso": "oidc", "callbackPaths": ["/vm-sign-in/callback"],
      "environment": {"issuer": "OIDC_ISSUER", "clientId": "OIDC_ID", "clientSecret": "OIDC_SECRET"}}}' \
  /tmp/nas-v2-link-before.json >/tmp/nas-v2-sign-in.json
link_document /tmp/nas-v2-sign-in.json || { cat /tmp/nas-v2-link-result.log >&2; fail "an application with a sign-in was refused"; }
wait_active nas-v2-vm-sign-in.service
podman exec systemd-nas-v2-vm-sign-in /bin/sh -c 'test -s "$SSL_CERT_FILE"' ||
  fail "a container does not get the certificate authority of the NAS"
sign_in_value() { podman exec systemd-nas-v2-vm-sign-in /bin/sh -c "printf %s \"\$$1\""; }
sign_in_address="$(podman exec systemd-nas-v2-vm-sign-in /bin/cat /etc/hosts | awk -v name="${PUBLIC_HOST%%:*}" '$2 == name { print $1; exit }')"
[[ -n "$sign_in_address" ]] || fail "a container does not know the address of the NAS"
sign_in_network() { nsenter --net --target "$(podman inspect --format '{{.State.Pid}}' systemd-nas-v2-vm-sign-in)" "$@"; }
sign_in_get() {
  sign_in_network curl --silent --max-time 15 --cacert /run/nas-caddy-ca/ca-bundle.crt --connect-to "::$sign_in_address:" "$@"
}
sign_in_issuer="$(sign_in_value OIDC_ISSUER)"
wait_identity_import
sign_in_get "$sign_in_issuer.well-known/openid-configuration" >/tmp/nas-v2-discovery.json || true
jq -e --arg issuer "$sign_in_issuer" '.issuer == $issuer' /tmp/nas-v2-discovery.json >/dev/null ||
  {
    head -c 500 /tmp/nas-v2-discovery.json >&2
    fail "a container does not find its provider in Authentik"
  }
# Authentik answers a known client that sends a wrong code with invalid_grant.
sign_in_get --data-urlencode grant_type=authorization_code --data-urlencode code=wrong \
  --data-urlencode "client_id=$(sign_in_value OIDC_ID)" --data-urlencode "client_secret=$(sign_in_value OIDC_SECRET)" \
  --data-urlencode "redirect_uri=https://$AUTHENTIK_PUBLIC_HOST/vm-sign-in/callback" \
  "$(jq -r .token_endpoint /tmp/nas-v2-discovery.json)" | jq -e '.error == "invalid_grant"' >/dev/null ||
  fail "Authentik does not accept the client of a container"
sign_in_origin="${sign_in_issuer%/identity/*}"
[[ "$(sign_in_get --output /dev/null --write-out '%{http_code}' "$sign_in_origin/cockpit/")" == 404 ]] ||
  fail "a container reached a page of the NAS over the way to Authentik"
! sign_in_network timeout 5 bash -c "</dev/tcp/$sign_in_address/22" 2>/dev/null || fail "a container reached another port of the NAS"
link_document /tmp/nas-v2-link-before.json || fail "the application with a sign-in could not be removed"
wait_inactive nas-v2--sign-in-network.service
pass "a container without other networks reaches its provider in Authentik, and nothing else"

# Authentik creates the accounts of an application with SCIM, and removes them
# again when their users leave the group.
podman load --input /etc/nas-test/oci-vm-sign-in.tar >/tmp/nas-v2-sign-in-load.log
jq '.services["vm-scim"] = {"name": "VM SCIM", "workload": {"kind": "daemon"}, "network": {"outboundDefault": "deny"},
    "runtime": {"type": "oci", "image": "localhost/nas-v2-vm-sign-in:v1", "pull": "never"},
    "routes": {"web": {"target": {"type": "http", "port": 8080}, "exposure": {"type": "path", "paths": ["/vm-scim"]}, "auth": {"mode": "upstream"}}},
    "identity": {"provisioning": "scim", "scimRoute": "web", "scimPath": "/scim/v2", "environment": {"scimToken": "SCIM_TOKEN"}}}' \
  /tmp/nas-v2-link-before.json >/tmp/nas-v2-scim.json
link_document /tmp/nas-v2-scim.json || { cat /tmp/nas-v2-link-result.log >&2; fail "an application with SCIM was refused"; }
wait_active nas-v2-vm-scim.service
wait_identity_import
scim_container=systemd-nas-v2-vm-scim
scim_token="$(podman exec "$scim_container" /bin/python3 -c 'import os, sys; sys.stdout.write(os.environ["SCIM_TOKEN"])')"
[[ "${#scim_token}" == 64 ]] || fail "the application gets no token for SCIM"
scim_door=http://127.0.0.1:1017/vm-scim
scim_status() { curl --silent --max-time 10 --output /dev/null --write-out '%{http_code}' "$@"; }
[[ "$(scim_status "$scim_door/ServiceProviderConfig")" == 401 ]] || fail "the application takes SCIM requests without its token"
[[ "$(scim_status -H "Authorization: Bearer $scim_token" "$scim_door/ServiceProviderConfig")" == 200 ]] ||
  fail "the application does not answer SCIM at the door of Caddy"
[[ "$(scim_status --path-as-is -H "Authorization: Bearer $scim_token" "$scim_door/../ServiceProviderConfig")" == 404 ]] ||
  fail "a dot segment leads out of the SCIM path"
[[ "$(runuser -u authentik -- curl --silent --max-time 10 --output /dev/null --write-out '%{http_code}' "$scim_door/ServiceProviderConfig")" == 401 ]] ||
  fail "Authentik does not reach the door of SCIM"
! runuser -u nobody -- curl --silent --max-time 5 --output /dev/null "$scim_door/ServiceProviderConfig" ||
  fail "a local user reached the door of SCIM"
scim_lan_address="$(ip -4 -o addr show scope global | awk '{ sub("/.*", "", $4); print $4; exit }')"
[[ -z "$scim_lan_address" ]] || ! curl --silent --max-time 5 --output /dev/null "http://$scim_lan_address:1017/vm-scim/ServiceProviderConfig" ||
  fail "the door of SCIM answers on the LAN"
scim_events() { podman logs "$scim_container" 2>&1 | jq -R -c 'fromjson? | select(.event != null)'; }
wait_scim_event() {
  local deadline=$((SECONDS + TEST_TIMEOUT))
  while ((SECONDS < deadline)); do
    scim_events | jq -e --arg event "$1" --arg user "$2" --argjson active "${3:-null}" \
      'select(.event == $event and .userName == $user and ($active == null or .active == $active))' >/dev/null && return 0
    sleep 2
  done
  scim_events >&2
  fail "the application did not see $1 of $2"
}
scim_sync() {
  local schedule
  schedule="$(authentik_api GET "tasks/schedules/?rel_obj_id=$scim_provider_pk&page_size=50" |
    jq -er '[.results[] | select(.rel_obj_model == "scimprovider")][0].id')"
  authentik_api POST "tasks/schedules/$schedule/send/" '{}' >/dev/null
}
authentik_test_admin_token() {
  local ak_bin admin_user
  ak_bin="$(systemctl show -p ExecStart --value authentik.service | sed -n 's/.*path=\([^ ;]*\).*/\1/p')"
  admin_user="$(setup_administrator)"
  (
    set -a
    # shellcheck source=/dev/null
    . /run/nas-authentik/environment
    if [[ -r /run/nas-secrets/authentik/environment ]]; then
      # shellcheck source=/dev/null
      . /run/nas-secrets/authentik/environment
    fi
    set +a
    runuser --user authentik --preserve-environment -- env \
      HOME=/var/lib/authentik AUTHENTIK_ENV=production \
      "$ak_bin" shell --command "
import secrets
from authentik.core.models import Token, TokenIntents, User
user = User.objects.get(username='${admin_user}')
token, _ = Token.objects.update_or_create(
    identifier='vm-sign-in-test-admin',
    defaults={'user': user, 'intent': TokenIntents.INTENT_API, 'expiring': False, 'key': secrets.token_hex(32)},
)
print(token.key)
"
  ) | tail -n 1
}
sign_in_admin_token="$(authentik_test_admin_token)"
[[ "${#sign_in_admin_token}" == 64 ]] || fail "could not issue temporary Authentik admin token for sign-in drills"
AUTHENTIK_BOOTSTRAP_TOKEN="$sign_in_admin_token"
scim_group="$(authentik_api GET 'core/groups/?name=application.vm-scim.access&page_size=100' |
  jq -er '.results[] | select(.name == "application.vm-scim.access") | .pk')"
scim_provider_pk="$(authentik_api GET 'providers/scim/?page_size=100' | jq -er '.results[] | select(.name == "scim.vm-scim") | .pk')"
scim_member="$(authentik_api POST core/users/ '{"username": "vm-scim-member", "name": "VM SCIM member"}' | jq -er .pk)"
scim_outsider="$(authentik_api POST core/users/ '{"username": "vm-scim-outsider", "name": "VM SCIM outsider"}' | jq -er .pk)"
authentik_api POST "core/groups/$scim_group/add_user/" "{\"pk\": $scim_member}" >/dev/null
scim_sync
wait_scim_event created vm-scim-member true
wait_scim_event created "$(setup_administrator)" true
! scim_events | jq -e 'select(.userName == "vm-scim-outsider")' >/dev/null ||
  fail "Authentik created the account of a person without access"
[[ "$(scim_events | jq -s '[.[] | select(.event == "refused")] | length')" == 2 ]] ||
  fail "Authentik sent a SCIM request that the application refused"
! scim_events | jq -e 'select(.event == "unknown")' >/dev/null ||
  fail "Authentik sent a request that the application does not know, such as one for groups"
pass "Authentik creates the accounts of the members of the group and of the administrators, and no others"

authentik_api PATCH "core/users/$scim_member/" '{"is_active": false}' >/dev/null
wait_scim_event updated vm-scim-member false
authentik_api PATCH "core/users/$scim_member/" '{"is_active": true}' >/dev/null
authentik_api POST "core/groups/$scim_group/remove_user/" "{\"pk\": $scim_member}" >/dev/null
scim_sync
wait_scim_event deleted vm-scim-member
pass "a disabled account is deactivated in the application and one that left the group is removed"

authentik_api DELETE "core/users/$scim_member/" >/dev/null
authentik_api DELETE "core/users/$scim_outsider/" >/dev/null
link_document /tmp/nas-v2-link-before.json || fail "the application with SCIM could not be removed"
wait_inactive nas-v2-vm-scim.service
wait_identity_import
authentik_api GET 'providers/scim/?page_size=100' | jq -e '[.results[] | select(.name == "scim.vm-scim")] | length == 0' >/dev/null ||
  fail "the SCIM provider of a removed application stays in Authentik"
pass "SCIM gives an application its accounts through the door of Caddy and nothing else"

# An application with sso: ldap binds through the Authentik LDAP outpost over
# the internal sign-in network. Only members of application.<id>.access and
# nas_admin can bind, and LDAP never listens on the LAN.
jq '.services["vm-ldap"] = {"name": "VM LDAP", "workload": {"kind": "daemon"}, "network": {"outboundDefault": "deny"},
    "runtime": {"type": "oci", "image": "localhost/nas-v2-vm-sign-in:v1", "pull": "never"},
    "routes": {"web": {"target": {"type": "http", "port": 8080}, "exposure": {"type": "path", "paths": ["/vm-ldap"]}, "auth": {"mode": "upstream"}}},
    "identity": {"sso": "ldap", "environment": {"ldapUrl": "LDAP_URL", "ldapBaseDn": "LDAP_BASE_DN"}}}' \
  /tmp/nas-v2-link-before.json >/tmp/nas-v2-ldap.json
link_document /tmp/nas-v2-ldap.json || { cat /tmp/nas-v2-link-result.log >&2; fail "an application with LDAP sign-in was refused"; }
wait_active nas-v2-vm-ldap.service
wait_active nas-authentik-ldap-outpost.service
wait_identity_import
ldap_container=systemd-nas-v2-vm-ldap
ldap_backend="$(oci_publication vm-ldap)"
[[ "$(podman exec "$ldap_container" /bin/python3 -c 'import os, sys; sys.stdout.write(os.environ["LDAP_URL"])')" == "ldap://192.0.2.1:1018" ]] ||
  fail "the LDAP container did not receive the internal sign-in LDAP URL"
[[ "$(podman exec "$ldap_container" /bin/python3 -c 'import os, sys; sys.stdout.write(os.environ["LDAP_BASE_DN"])')" == "dc=vm-ldap,dc=nas" ]] ||
  fail "the LDAP container did not receive its derived base DN"
ldap_lan_address="$(ip -4 -o addr show scope global | awk '{ sub("/.*", "", $4); print $4; exit }')"
for ldap_port in 1018 3389 6636; do
  [[ -z "$ldap_lan_address" ]] || ! timeout 3 bash -c "</dev/tcp/$ldap_lan_address/$ldap_port" 2>/dev/null ||
    fail "LDAP listens on the LAN port $ldap_port"
done
ldap_net() { nsenter --net --target "$(podman inspect --format '{{.State.Pid}}' "$ldap_container")" "$@"; }
for blocked_port in 22 1017 1021; do
  ! ldap_net timeout 3 bash -c "</dev/tcp/192.0.2.1/$blocked_port" 2>/dev/null ||
    fail "an LDAP container reached host port $blocked_port over the sign-in network"
done
AUTHENTIK_BOOTSTRAP_TOKEN="$sign_in_admin_token"
ldap_group="$(authentik_api GET 'core/groups/?name=application.vm-ldap.access&page_size=100' |
  jq -er '.results[] | select(.name == "application.vm-ldap.access") | .pk')"
ldap_member="$(authentik_api POST core/users/ '{"username": "vm-ldap-member", "name": "VM LDAP member"}' | jq -er .pk)"
ldap_outsider="$(authentik_api POST core/users/ '{"username": "vm-ldap-outsider", "name": "VM LDAP outsider"}' | jq -er .pk)"
authentik_api POST "core/users/$ldap_member/set_password/" '{"password": "vm-ldap-member-password"}' >/dev/null
authentik_api POST "core/users/$ldap_outsider/set_password/" '{"password": "vm-ldap-outsider-password"}' >/dev/null
authentik_api POST "core/groups/$ldap_group/add_user/" "{\"pk\": $ldap_member}" >/dev/null
ldap_login_code() {
  jq -cn --arg u "$1" --arg p "$2" '{username: $u, password: $p}' |
    curl --silent --max-time 15 --output /dev/null --write-out '%{http_code}' \
      -H 'Content-Type: application/json' --data-binary @- "http://$ldap_backend/ldap/login"
}
ldap_deadline=$((SECONDS + TEST_TIMEOUT))
until [[ "$(ldap_login_code vm-ldap-member vm-ldap-member-password)" == 200 ]]; do
  ((SECONDS < ldap_deadline)) || { journalctl -b -n 60 --no-pager -u nas-authentik-ldap-outpost.service >&2 || true; fail "a member of application.vm-ldap.access could not bind via LDAP"; }
  sleep 2
done
[[ "$(ldap_login_code "$(setup_administrator)" nasadmin-vm-password)" == 200 ]] ||
  fail "a nas_admin member could not bind via LDAP"
[[ "$(ldap_login_code vm-ldap-outsider vm-ldap-outsider-password)" == 403 ]] ||
  fail "a user outside application.vm-ldap.access bound via LDAP"
[[ "$(ldap_login_code vm-ldap-member wrong-password)" == 401 ]] ||
  fail "LDAP bind accepted a wrong password"
authentik_api PATCH "core/users/$ldap_member/" '{"is_active": false}' >/dev/null
[[ "$(ldap_login_code vm-ldap-member vm-ldap-member-password)" == 401 ]] ||
  fail "a disabled user could still bind via LDAP"
authentik_api PATCH "core/users/$ldap_member/" '{"is_active": true}' >/dev/null
authentik_api POST "core/groups/$ldap_group/remove_user/" "{\"pk\": $ldap_member}" >/dev/null
[[ "$(ldap_login_code vm-ldap-member vm-ldap-member-password)" == 403 ]] ||
  fail "a user removed from application.vm-ldap.access could still bind via LDAP"
authentik_api DELETE "core/users/$ldap_member/" >/dev/null
authentik_api DELETE "core/users/$ldap_outsider/" >/dev/null
link_document /tmp/nas-v2-link-before.json || fail "the application with LDAP could not be removed"
wait_inactive nas-v2-vm-ldap.service
wait_inactive nas-authentik-ldap-outpost.service
wait_identity_import
authentik_api GET 'providers/ldap/?page_size=100' | jq -e '[.results[] | select(.name == "ldap.vm-ldap")] | length == 0' >/dev/null ||
  fail "the LDAP provider of a removed application stays in Authentik"
authentik_api GET 'outposts/instances/?page_size=100' | jq -e '[.results[] | select(.name == "nas-ldap")] | length == 0' >/dev/null ||
  fail "the LDAP outpost stays in Authentik after the last LDAP application is removed"
pass "LDAP binds only members of application.<id>.access and nas_admin over the internal network, never on the LAN"

# An application with sso: proxy-basic authenticates users through the dedicated
# Authentik proxy-basic outpost on 127.0.0.1:1019, sends HTTP Basic credentials
# from per-service user attributes, fails closed when the password attribute is
# missing or the user is not in application.<id>.access / nas_admin, and never
# leaks Authentik headers or cookies to the backend.
basic_host="vm-basic.nas.test"
jq --arg host "$basic_host" '.services["vm-basic"] = {"name": "VM Basic", "workload": {"kind": "daemon"}, "network": {"outboundDefault": "deny"},
    "runtime": {"type": "oci", "image": "localhost/nas-v2-vm-sign-in:v1", "pull": "never"},
    "routes": {"web": {"target": {"type": "http", "port": 8080}, "exposure": {"type": "hostname", "hostnames": [$host], "path": "/"}, "auth": {"mode": "upstream"}}},
    "identity": {"sso": "proxy-basic", "basicRoute": "web"}}' \
  /tmp/nas-v2-link-before.json >/tmp/nas-v2-basic.json
link_document /tmp/nas-v2-basic.json || { cat /tmp/nas-v2-link-result.log >&2; fail "an application with proxy-basic sign-in was refused"; }
wait_active nas-v2-vm-basic.service
wait_active nas-authentik-proxy-basic-outpost.service
wait_identity_import
basic_lan_address="$(ip -4 -o addr show scope global | awk '{ sub("/.*", "", $4); print $4; exit }')"
[[ -z "$basic_lan_address" ]] || ! timeout 3 bash -c "</dev/tcp/$basic_lan_address/1019" 2>/dev/null ||
  fail "the proxy-basic outpost listens on the LAN"
! runuser -u nobody -- curl --silent --max-time 5 --output /dev/null http://127.0.0.1:1019/outpost.goauthentik.io/ping ||
  fail "another local user reached the proxy-basic outpost on loopback"
wait_http "http://127.0.0.1:1019/outpost.goauthentik.io/ping" -H "Host: $basic_host"
AUTHENTIK_BOOTSTRAP_TOKEN="$sign_in_admin_token"
authentik_api GET 'providers/proxy/?page_size=100' | jq -e --arg host "https://$basic_host" '
  .results[] | select(.name == "proxy.vm-basic") |
  .mode == "forward_single" and
  .external_host == $host and
  .basic_auth_enabled == true and
  .basic_auth_user_attribute == "nas.basic.vm-basic.username" and
  .basic_auth_password_attribute == "nas.basic.vm-basic.password" and
  .intercept_header_auth == false and
  (.property_mappings | length) == 5
' >/dev/null || fail "proxy.vm-basic provider does not match the expected basic-auth and scope configuration"
authentik_api GET 'outposts/instances/?page_size=100' | jq -e '
  .results[] | select(.name == "nas-proxy-basic") | .type == "proxy" and (.providers | length) >= 1
' >/dev/null || fail "nas-proxy-basic outpost was not attached to proxy.vm-basic"
basic_deadline=$((SECONDS + TEST_TIMEOUT))
basic_unauth=""
while true; do
  basic_unauth="$(curl --silent --show-error --insecure --output /dev/null --write-out '%{http_code} %{redirect_url}' \
    --resolve "$basic_host:443:127.0.0.1" \
    -H 'Authorization: Basic Zm9yZ2VkOnBhc3M=' \
    -H 'Remote-User: akadmin' \
    -H 'X-Authentik-Username: akadmin' \
    -H 'X-Authentik-Groups: nas_admin' \
    "https://$basic_host/basic/whoami")"
  case "$basic_unauth" in
    # The outpost starts the sign-in itself and wants the answer at the host of the application.
    "302 https://$AUTHENTIK_PUBLIC_HOST/identity/application/o/authorize/?"*"redirect_uri=https%3A%2F%2F$basic_host%2Foutpost.goauthentik.io%2Fcallback"*) break ;;
    200*) fail "unauthenticated proxy-basic request with forged headers reached the backend: $basic_unauth" ;;
  esac
  ((SECONDS < basic_deadline)) || {
    journalctl -b -n 60 --no-pager -u nas-authentik-proxy-basic-outpost.service >&2 || true
    fail "unauthenticated proxy-basic request with forged headers was not redirected to outpost sign-in: $basic_unauth"
  }
  sleep 2
done
basic_group="$(authentik_api GET 'core/groups/?name=application.vm-basic.access&page_size=100' |
  jq -er '.results[] | select(.name == "application.vm-basic.access") | .pk')"
basic_member="$(authentik_api POST core/users/ '{"username": "vm-basic-member", "name": "VM Basic member"}' | jq -er .pk)"
basic_outsider="$(authentik_api POST core/users/ '{"username": "vm-basic-outsider", "name": "VM Basic outsider", "attributes": {"nas.basic.vm-basic.username": "outsider-basic", "nas.basic.vm-basic.password": "outsider-secret"}}' | jq -er .pk)"
authentik_api POST "core/users/$basic_member/set_password/" '{"password": "vm-basic-member-password"}' >/dev/null
authentik_api POST "core/users/$basic_outsider/set_password/" '{"password": "vm-basic-outsider-password"}' >/dev/null
authentik_api POST "core/groups/$basic_group/add_user/" "{\"pk\": $basic_member}" >/dev/null
basic_sign_in_get() {
  python3 - "$CONFIG_DIR/tests/vm" "https://$AUTHENTIK_PUBLIC_HOST" "https://$basic_host/basic/whoami" "$1" "$2" <<'PY'
import json
import sys
import urllib.parse

sys.path.insert(0, sys.argv[1])
from agents import Client

origin, url, user, password = sys.argv[2:6]
client = Client(origin)
current = url
for _ in range(16):
    status, headers, body = client.request(current)
    if status in (301, 302, 303, 307, 308) and headers.get("Location"):
        nxt = urllib.parse.urljoin(current, headers["Location"])
        if "/if/flow/" in nxt or "/flows/" in nxt:
            parsed = urllib.parse.urlsplit(nxt)
            parts = [p for p in parsed.path.split("/") if p]
            idx = parts.index("flow") if "flow" in parts else parts.index("flows")
            slug = parts[idx + 1]
            executor = f"/identity/api/v3/flows/executor/{slug}/?" + urllib.parse.urlencode({"query": parsed.query})
            challenge = client.document(executor)
            if challenge.get("component") == "ak-stage-access-denied":
                print(json.dumps({"status": 403, "denied": True}))
                sys.exit(0)
            while True:
                comp = challenge["component"]
                if comp == "xak-flow-redirect":
                    current = urllib.parse.urljoin(origin, challenge["to"])
                    break
                if comp == "ak-stage-access-denied":
                    print(json.dumps({"status": 403, "denied": True}))
                    sys.exit(0)
                answers = {
                    "ak-stage-identification": {"uid_field": user, "password": password},
                    "ak-stage-password": {"password": password},
                    "ak-stage-user-login": {"remember_me": False},
                    "ak-stage-consent": {"token": challenge.get("token", "")},
                }
                if comp not in answers or challenge.get("response_errors"):
                    raise RuntimeError(f"unexpected flow stage: {challenge}")
                csrf = next((c.value for c in client.jar if c.name == "authentik_csrf"), "")
                st, hdrs, raw = client.request(
                    executor,
                    json.dumps(answers[comp] | {"component": comp}).encode(),
                    {"Content-Type": "application/json", "X-authentik-CSRF": csrf, "Referer": origin + "/"},
                )
                if st not in (200, 302):
                    raise RuntimeError(f"flow post {comp}: {st} {raw[:200]!r}")
                challenge = client.document(hdrs["Location"] if st == 302 else executor)
            continue
        current = nxt
        continue
    address = urllib.parse.urlsplit(current)
    if address.netloc != urllib.parse.urlsplit(url).netloc:
        # Authentik shows its page "Access denied" with status 200 and gives out no code.
        if status == 200 and address.path == "/identity/application/o/authorize/":
            print(json.dumps({"status": 403, "denied": True}))
            sys.exit(0)
        raise RuntimeError(f"the sign-in ends at {address.netloc}{address.path}: {status} {body[:200]!r}")
    parsed_body = None
    try:
        parsed_body = json.loads(body.decode("utf-8"))
    except Exception:
        parsed_body = body.decode("utf-8", "replace")[:200]
    print(json.dumps({"status": status, "body": parsed_body}))
    sys.exit(0)
raise RuntimeError("too many redirects during proxy-basic sign-in")
PY
}
# Member without Basic password attribute must fail closed with 403.
basic_deadline=$((SECONDS + TEST_TIMEOUT))
basic_no_attr=""
until basic_no_attr="$(basic_sign_in_get vm-basic-member vm-basic-member-password 2>/dev/null)" &&
  jq -e '.status == 403' <<<"$basic_no_attr" >/dev/null; do
  ((SECONDS < basic_deadline)) || {
    journalctl -b -n 60 --no-pager -u nas-authentik-proxy-basic-outpost.service >&2 || true
    fail "proxy-basic member without password attribute did not fail closed with 403: $basic_no_attr"
  }
  sleep 2
done
# Set per-service Basic attributes; member now reaches the backend with Basic auth and zero leaked Authentik state.
basic_app_secret="vm-basic-app-secret-value"
basic_app_digest="$(printf '%s' "$basic_app_secret" | sha256sum | awk '{ print $1 }')"
authentik_api PATCH "core/users/$basic_member/" \
  "{\"attributes\": {\"nas.basic.vm-basic.username\": \"app-basic-user\", \"nas.basic.vm-basic.password\": \"$basic_app_secret\"}}" >/dev/null
basic_ok="$(basic_sign_in_get vm-basic-member vm-basic-member-password)"
jq -e --arg user "app-basic-user" --arg digest "$basic_app_digest" \
  '.status == 200 and .body.user == $user and .body.passwordSha256 == $digest' <<<"$basic_ok" >/dev/null ||
  fail "proxy-basic member did not receive expected Basic credentials: $basic_ok"
# Outsider is refused even when Basic attributes are populated.
basic_denied="$(basic_sign_in_get vm-basic-outsider vm-basic-outsider-password)"
jq -e '.status == 403' <<<"$basic_denied" >/dev/null ||
  fail "proxy-basic outsider with attributes was not refused: $basic_denied"
authentik_api DELETE "core/users/$basic_member/" >/dev/null
authentik_api DELETE "core/users/$basic_outsider/" >/dev/null
link_document /tmp/nas-v2-link-before.json || fail "the application with proxy-basic could not be removed"
wait_inactive nas-v2-vm-basic.service
wait_inactive nas-authentik-proxy-basic-outpost.service
wait_identity_import
authentik_api GET 'providers/proxy/?page_size=100' | jq -e '[.results[] | select(.name == "proxy.vm-basic")] | length == 0' >/dev/null ||
  fail "the proxy-basic provider of a removed application stays in Authentik"
authentik_api GET 'outposts/instances/?page_size=100' | jq -e '[.results[] | select(.name == "nas-proxy-basic")] | length == 0' >/dev/null ||
  fail "the proxy-basic outpost stays in Authentik after the last proxy-basic application is removed"
authentik_api DELETE 'core/tokens/vm-sign-in-test-admin/' >/dev/null
pass "proxy-basic sends per-service HTTP Basic credentials from user attributes, fails closed when missing or unauthorized, and never leaks Authentik headers"

oci_revision="$(nas-managed-services-control document | jq -er .revision)"
jq .document /tmp/nas-v2-oci-original.json >/tmp/nas-v2-oci-remove.json
change_applications replace-json-document - "$oci_revision" \
  </tmp/nas-v2-oci-remove.json >/tmp/nas-v2-oci-remove-result.json
wait_inactive nas-v2-vm-oci-probe.service
! systemctl --failed --no-legend --plain | grep -F 'nas-v2-vm-oci-probe.service' >/dev/null ||
  fail "removed OCI service retained failed systemd state"
[[ ! -e /run/containers/systemd/nas-v2-vm-oci-probe.container ]] || fail "removed OCI Quadlet projection remains"
[[ ! -e /run/containers/systemd/nas-v2-net-vm-oci-probe.network ]] || fail "removed OCI network projection remains"
[[ ! -e /run/systemd/generator/nas-v2-vm-oci-probe.service ]] || fail "removed OCI generated unit remains"
! podman container exists systemd-nas-v2-vm-oci-probe || fail "removed OCI container remains"
! podman network exists nas-v2-vm-oci-probe || fail "removed OCI network remains"
! podman container exists systemd-nas-v2-vm-oci-twin || fail "removed OCI container of the second application remains"
! grep -Fq '/vm-oci-probe/' /run/nas-control/caddy-managed.conf || fail "removed OCI route remains"
wait_identity_import
grep -B3 -F 'name: "application.vm-oci-probe.access"' /var/lib/authentik/nas-managed/nas-managed-services-v2.yaml |
  grep -F 'state: absent' >/dev/null || fail "removed OCI authorization capability tombstone is missing"
jq -e '(.groups | index("application.vm-oci-probe.access")) == null' \
  /var/lib/nas-control/authentik-v2-objects.json >/dev/null ||
  fail "removed OCI authorization capability remains in the object manifest"
AUTHENTIK_BOOTSTRAP_TOKEN="$(< /run/nas-authentik/api-token)"
authentik_api GET 'core/groups/?name=application.vm-oci-probe.access&page_size=100' \
  >/tmp/nas-v2-oci-authentik-groups.json
jq -e '[.results[] | select(.name == "application.vm-oci-probe.access")] | length == 0' \
  /tmp/nas-v2-oci-authentik-groups.json >/dev/null ||
  fail "removed OCI authorization capability remains installed in Authentik"
pass "unknown OCI service removal cleaned native runtime, route, and authorization projections"
assert_oci_retained_state
pass "OCI definition removal retained authoritative data and credential source"
# Sanoid may snapshot either fixture during the drill. Exercise that case even
# when no timer fires; -r stays within these test-owned datasets, unlike -R. The
# copy of an update is a clone, so the newest goes first.
while read -r oci_owned; do
  zfs snapshot "$oci_owned@cleanup-probe"
  zfs destroy -r "$oci_owned"
done < <(oci_restored_datasets | sort -r; echo "$oci_dataset")
rm -rf -- "$oci_backup_tree" /var/lib/nas-backup/data-restore.json /var/lib/nas-updates
rm -- "$oci_credential"
rmdir /run/nas-secrets/vm-oci-probe

log "Application presets"
bash "$CONFIG_DIR/tests/vm/presets.sh" "$PUBLIC_HOST" || fail "a preset does not work as it is"
pass "every preset installs unchanged, and its application works"

log "Observability and notifications"
for unit in \
  victoriametrics.service telegraf.service vmalert-nas.service \
  alertmanager.service alertmanager-ntfy.service grafana.service ntfy-sh.service; do
  systemctl cat "$unit" >/dev/null 2>&1 || fail "expected enabled unit is missing: $unit"
  wait_active "$unit"
done
wait_http http://127.0.0.1:8428/victoriametrics/ping
wait_http http://127.0.0.1:9093/-/ready
wait_http http://grafana/api/health --unix-socket /run/grafana/grafana.sock
curl --fail --silent --show-error --output /dev/null http://127.0.0.1:2586/v1/health || fail "ntfy is not healthy"
curl --insecure --fail --silent --show-error --resolve "$PUBLIC_HOST:2443:127.0.0.1" \
  "https://$PUBLIC_HOST:2443/v1/health" | jq -e '.healthy == true' >/dev/null || \
  fail "ntfy is not reachable through its HTTPS origin"
log "Notification dependency failure and recovery"
alert_payload='[{"labels":{"alertname":"QemuNtfyDependency","severity":"warning","instance":"qemu"},"annotations":{"summary":"ntfy outage test"}}]'
systemctl stop ntfy-sh.service
wait_inactive ntfy-sh.service
ntfy_down_code="$(curl --silent --output /tmp/nas-alert-ntfy-down.json --write-out '%{http_code}' \
  -H 'Content-Type: application/json' --data-binary "$alert_payload" \
  http://127.0.0.1:9093/api/v2/alerts || true)"
[[ "$ntfy_down_code" == 200 ]] || fail "Alertmanager did not accept an alert during ntfy outage (HTTP $ntfy_down_code)"
systemctl is-active --quiet alertmanager.service || fail "Alertmanager stopped during ntfy outage"
curl --fail --silent --show-error http://127.0.0.1:9093/api/v2/alerts | \
  jq -e '.[] | select(.labels.alertname == "QemuNtfyDependency")' >/dev/null || \
  fail "Alertmanager did not retain the alert during ntfy outage"
systemctl start ntfy-sh.service
wait_active ntfy-sh.service
wait_http http://127.0.0.1:2586/v1/health
systemctl restart alertmanager-ntfy.service
wait_active alertmanager-ntfy.service
ntfy_recovered_code="$(curl --silent --output /tmp/nas-alert-ntfy-recovered.json --write-out '%{http_code}' \
  -H 'Content-Type: application/json' --data-binary "$alert_payload" \
  http://127.0.0.1:9093/api/v2/alerts)"
[[ "$ntfy_recovered_code" == 200 ]] || fail "Alertmanager did not accept an alert after ntfy restart (HTTP $ntfy_recovered_code)"
[[ "$(systemctl show --property=ExecStart --value nas-alertmanager-ntfy-config.service)" == *bin/nas-alertmanager-ntfy-config* ]] || \
  fail "alertmanager-ntfy credentials were not rendered by nas-alertmanager-ntfy-config"
[[ "$(stat -c %a /run/nas-alertmanager-ntfy/config.yml)" == 400 ]] || fail "alertmanager-ntfy runtime config is not mode 0400"
python3 - "$TEST_TIMEOUT" <<'VERIFY_NTFY'
import base64
import json
import pathlib
import sys
import time
import urllib.error
import urllib.request

config = json.loads(pathlib.Path('/run/nas-alertmanager-ntfy/config.yml').read_text())['ntfy']
auth = config['auth']['basic']
authorization = base64.b64encode(f"{auth['username']}:{auth['password']}".encode()).decode()
request = urllib.request.Request(
    'http://127.0.0.1:2586/' + config['notification']['topic'] + '/json?poll=1&since=all',
    headers={'Authorization': 'Basic ' + authorization},
)
deadline = time.monotonic() + int(sys.argv[1])
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            messages = [json.loads(line) for line in response if line.strip()]
        if any('alertname = QemuNtfyDependency' in message.get('tags', []) for message in messages):
            break
    except (urllib.error.URLError, TimeoutError):
        pass
    time.sleep(2)
else:
    raise SystemExit('FAIL: Alertmanager retry did not deliver the retained alert to ntfy')
VERIFY_NTFY
pass "Alertmanager remains available during ntfy outage and the ntfy bridge recovers cleanly"
! nas-alert $'Injected title\r\nX-NAS-Test: injected' 'must not send' >/tmp/nas-alert-header-injection.log 2>&1 || \
  fail "nas-alert accepted a CRLF header-injection title"
grep -q 'one line' /tmp/nas-alert-header-injection.log
nas-alert 'QEMU integration test' 'NixOS NAS notification path is healthy.'
curl --fail --silent --show-error http://127.0.0.1:9093/api/v2/alerts |
  jq -e 'any(.[]; .labels.alertname == "NasEvent" and .annotations.summary == "QEMU integration test")' >/dev/null ||
  fail "nas-alert did not submit a native event to Alertmanager"
systemctl restart alertmanager.service
wait_http http://127.0.0.1:9093/-/ready
systemctl restart nas-alert-pending.service
curl --fail --silent --show-error http://127.0.0.1:9093/api/v2/alerts |
  jq -e 'any(.[]; .annotations.summary == "QEMU integration test")' >/dev/null ||
  fail "Alertmanager lost a native event in a restart"
systemctl start nas-alert-test.service || fail "the test alert was not delivered"
find /nix/store -maxdepth 4 -type d -path '/nix/store/*-cockpit-zfs-*/share/cockpit/zfs' -print -quit | grep . >/dev/null
find /nix/store -maxdepth 8 -type f \
  -path '/nix/store/*-cockpit-nas-management/share/cockpit/nas/docs/index.html' -print -quit | grep . >/dev/null
pass "observability stack, notification delivery, and Cockpit assets are present"

# ZED reports a failed disk through Alertmanager.
wait_active zfs-zed.service
truncate -s 128M /var/tmp/nas-vm-zed-a /var/tmp/nas-vm-zed-b
zpool create -f -m none vmzed mirror /var/tmp/nas-vm-zed-a /var/tmp/nas-vm-zed-b
zpool offline -f vmzed /var/tmp/nas-vm-zed-b
zed_topic="$(cat /run/nas-secrets/observability/ntfy-topic)"
zed_deadline=$((SECONDS + 90))
until curl --silent --config - "http://127.0.0.1:2586/$zed_topic/json?poll=1&since=all" \
  <<<"user = \"admin:$(cat /run/nas-secrets/observability/ntfy-admin-password)\"" |
  jq -es 'any(.[]; ([.title, .message] | map(. // "") | join("\n")) as $text |
    ($text | contains("vmzed") and contains("FAULTED") and contains("nas-vm-zed-b")))' >/dev/null; do
  ((SECONDS < zed_deadline)) || {
    zpool status vmzed >&2 || true
    zpool events vmzed >&2 || true
    journalctl --boot --no-pager --lines=40 --unit=zfs-zed.service >&2 || true
    fail "a failed disk did not reach ntfy through Alertmanager"
  }
  sleep 1
done
zpool destroy vmzed
rm -f -- /var/tmp/nas-vm-zed-a /var/tmp/nas-vm-zed-b
pass "a disk that fails sends an alert at once"

log "Cockpit protected-restart action"
protected_restart_ready() {
  wait_active nas-protected-services.target
  wait_active caddy.service
  wait_active copyparty.service
  wait_active authentik.service
  wait_active nas-authentik-proxy-outpost.service
  wait_http "http://127.0.0.1:$AUTHENTIK_OUTPOST_PORT/outpost.goauthentik.io/ping"
}
# The oneshot worker is unreferenced once inactive, so systemd unloads it and
# its ExecMain/Result properties reset. Read the start-job outcome from PID 1's
# journal records after a cursor instead.
protected_restart_cursor() {
  journalctl -n 1 -o json | jq -er '.__CURSOR'
}
protected_restart_job_results() {
  journalctl --after-cursor="$1" -o json _PID=1 UNIT=nas-protected-restart.service JOB_TYPE=start |
    jq -r '.JOB_RESULT // "queued"'
}
protected_restart_worker_finished() {
  local cursor=$1 results deadline=$((SECONDS + TEST_TIMEOUT))
  while ((SECONDS < deadline)); do
    results="$(protected_restart_job_results "$cursor" | grep -vx queued || true)"
    if [[ "$results" == "done" ]]; then
      return 0
    elif [[ -n "$results" ]]; then
      journalctl --after-cursor="$cursor" -u nas-protected-restart.service --no-pager >&2 || true
      fail "protected-restart worker start job finished with: ${results//$'\n'/,}"
    fi
    sleep 2
  done
  journalctl --after-cursor="$cursor" -u nas-protected-restart.service --no-pager >&2 || true
  fail "timed out waiting for the protected-restart worker"
}
# The API fails with status 1 for every reason; the retry reads the message.
request_protected_restart() {
  nas-cockpit-api action protected-restart >/tmp/nas-protected-restart.json || return 75
}
activate_wrong_password() {
  printf '%s\n' wrong-password | run_as_admin nas-secrets activate-stdin
}
stop_protected_restart_holder() {
  rm -f /run/nas-vm-protected-restart-lock-held
  [[ -n "${protected_restart_holder:-}" ]] || return 0
  nas_vm_stop_process "$protected_restart_holder" "$(nas_vm_kill_after_seconds)" || true
  protected_restart_holder=""
}
nas_vm_cleanup_add stop_protected_restart_holder
protected_restart_ready
copyparty_invocation="$(systemctl show copyparty.service --property=InvocationID --value)"
[[ -n "$copyparty_invocation" ]] || fail "CopyParty has no invocation before protected restart"
restart_cursor="$(protected_restart_cursor)"
hold_operation_lock vm-protected-restart-collision /run/nas-vm-protected-restart-lock-held
protected_restart_holder=$OPERATION_LOCK_HOLDER
if nas-cockpit-api action protected-restart >/tmp/nas-protected-restart-busy.json 2>/tmp/nas-protected-restart-busy.err; then
  fail "protected restart ran while another privileged operation held the appliance lock"
fi
rm -f /run/nas-vm-protected-restart-lock-held
wait "$protected_restart_holder"
protected_restart_holder=""
grep -F 'Another privileged operation conflicts with protected-restart' /tmp/nas-protected-restart-busy.err >/dev/null ||
  fail "busy protected restart did not report the conflicting operation"
restart_results="$(protected_restart_job_results "$restart_cursor")" ||
  fail "could not read protected restart job results"
[[ -z "$restart_results" ]] || fail "busy protected restart started its worker"
[[ "$(systemctl show copyparty.service --property=InvocationID --value)" == "$copyparty_invocation" ]] ||
  fail "busy protected restart restarted protected services"
pass "Cockpit protected restart refuses a conflicting privileged operation before starting its worker"

restart_cursor="$(protected_restart_cursor)"
retry_when_operation_busy /tmp/nas-protected-restart.log request_protected_restart ||
  fail "the protected restart was not accepted"
jq -e '.ok == true and .action == "protected-restart" and .commands[0].returncode == 0' \
  /tmp/nas-protected-restart.json >/dev/null
protected_restart_worker_finished "$restart_cursor"
[[ "$(systemctl show copyparty.service --property=InvocationID --value)" != "$copyparty_invocation" ]] ||
  fail "protected restart did not restart CopyParty"
protected_restart_ready
nas-cockpit-api operations | jq -e '(has("error") | not) and all(.active[]; .action != "protected-restart")' >/dev/null ||
  fail "protected-restart worker still owns the operation lock after finishing"
pass "Cockpit API protected restart runs under the systemd worker's operation lock and releases it"

copyparty_invocation="$(systemctl show copyparty.service --property=InvocationID --value)"
wait_operation_lock_idle
restart_cursor="$(protected_restart_cursor)"
protected_restart_secret_dir=$(mktemp -d /run/nas-protected-restart-browser.XXXXXX)
cleanup_protected_restart_secrets() {
  [[ -n "$protected_restart_secret_dir" ]] || return 0
  rm -rf -- "$protected_restart_secret_dir"
}
nas_vm_cleanup_add cleanup_protected_restart_secrets
chmod 0700 "$protected_restart_secret_dir"
printf '%s\n' nasadmin-vm-password >"$protected_restart_secret_dir/administrator"
chmod 0600 "$protected_restart_secret_dir/administrator"
timeout --foreground --signal=TERM --kill-after="$(nas_vm_kill_after_seconds)s" \
  "$(nas_vm_timeout_value protectedRestartBrowser)" python3 /var/lib/nas-test/repo/tests/browser/authz.py \
  --origin "https://$AUTHENTIK_PUBLIC_HOST" \
  --cockpit-protected-restart-only \
  --administrator-password-file "$protected_restart_secret_dir/administrator"
cleanup_protected_restart_secrets
protected_restart_secret_dir=""
protected_restart_worker_finished "$restart_cursor"
[[ "$(systemctl show copyparty.service --property=InvocationID --value)" != "$copyparty_invocation" ]] ||
  fail "Cockpit GUI protected restart did not restart CopyParty"
protected_restart_ready
nas-cockpit-api audit >/tmp/nas-audit.json
jq -e '[.events[] | select(.action == "action" and .target == "protected-restart" and .via == "cockpit" and .users == ["nasadmin"])] | length > 0' \
  /tmp/nas-audit.json >/dev/null || { jq '.events[:10]' /tmp/nas-audit.json >&2; fail "the audit log does not name the administrator of the page"; }
jq -e '.damaged == 0 and (.authentik.events | type == "array")
  and any(.events[]; .action == "state-restore" and .outcome == "done")
  and any(.events[]; .action == "applications-revision" and (.target | test("^[0-9a-f]{40,64}$")))' \
  /tmp/nas-audit.json >/dev/null || { jq '{damaged, authentik, actions: [.events[].action]}' /tmp/nas-audit.json >&2; fail "the audit log is incomplete"; }
pass "the audit log names who changed the NAS"
pass "Cockpit GUI protected restart completes and Cockpit recovers with protected services ready"

log "An agent over MCP"
wait_operation_lock_idle
python3 "$CONFIG_DIR/tests/vm/agents.py" run --origin "https://$AUTHENTIK_PUBLIC_HOST" \
  --password-file /var/lib/nas-test/setup/nasadmin.password || {
  journalctl --boot --no-pager --lines=60 --unit=nas-mcp.service --unit=nas-managed-services-authentik-reconcile.service >&2
  fail "an agent cannot use the NAS within its limits, or beyond them"
}
pass "an agent signs in through Authentik, keeps to its limits, and an approval runs one call"

log "Secret stop/reactivation transaction"
# Declared before the OCI baseline so that baseline's revision stays exact.
python3 "$CONFIG_DIR/tests/vm/lifecycle-probe.py" create
python3 "$CONFIG_DIR/tests/vm/oci-probe.py" create
caddy_invocation="$(systemctl show caddy.service --property=InvocationID --value)"
authentik_invocation="$(systemctl show authentik.service --property=InvocationID --value)"
mount_guard_invocation="$(systemctl show nas-storage-mount-guard.service --property=InvocationID --value)"
hangar_test slow
hangar_test buddy-failed
retry_when_operation_busy /tmp/nas-secrets-stop.log run_as_admin nas-secrets stop
wait_inactive nas-v2-vm-oci-persist.service
python3 "$CONFIG_DIR/tests/vm/oci-probe.py" locked
python3 "$CONFIG_DIR/tests/vm/lifecycle-probe.py" locked
# A boot-mode identity or proxy start can follow the protected target stop.
wait_invocation_stopped caddy.service "$caddy_invocation"
wait_inactive copyparty.service
wait_invocation_stopped authentik.service "$authentik_invocation"
# Dependencies can check the still-mounted unencrypted dataset while locked.
wait_invocation_stopped nas-storage-mount-guard.service "$mount_guard_invocation"
! systemctl is-active --quiet nas-protected-services.target || fail "protected target remained active after secret stop"
wait_active nas-cockpit-sso.service
! systemctl is-active --quiet cockpit.socket || fail "stock Cockpit socket started after setup"
[[ -S /run/nas-cockpit-sso/ws.sock ]] || fail "Cockpit permissioned Unix listener is missing"
! ss -ltnp | grep -F 'cockpit-ws' || fail "Unauthenticated Cockpit root bridge opened a TCP listener"
[[ ! -e /run/nas-secrets ]] || fail "runtime secret tree survived nas-secrets stop"
hangar_test locked
hangar_test stopped
remote_access_test locked
python3 "$CONFIG_DIR/tests/vm/agents.py" locked --origin "https://$AUTHENTIK_PUBLIC_HOST" || fail "agents reach the locked NAS"
pass "no VPN exists while the NAS is locked"

retry_when_operation_busy /tmp/nas-secrets-activate.log activate_secrets
wait_active caddy.service
hangar_test recovered
remote_access_test recovered
pass "NetBird returns with the unlock, and a removed device loses its access"
wait_active copyparty.service
wait_active authentik.service
python3 "$CONFIG_DIR/tests/vm/lifecycle-probe.py" recovered

! retry_when_operation_busy /tmp/nas-secrets-wrong-active.log activate_wrong_password ||
  fail "wrong password was accepted while active"
! grep -F 'Another privileged operation conflicts' /tmp/nas-secrets-wrong-active.log >/dev/null ||
  fail "wrong-password activation was refused by operation coordination instead of being checked"
systemctl is-active --quiet nas-protected-services.target
[[ -f /run/nas-secrets/ready ]]
wait_syncthing_sync_success
pass "secret stop, reactivation, and wrong-password rollback behavior passed"

log "Managed Services recovery across secret activation and rollback"
python3 "$CONFIG_DIR/tests/vm/lifecycle-probe.py" break
retry_when_operation_busy /tmp/nas-secrets-stop.log run_as_admin nas-secrets stop
retry_when_operation_busy /tmp/nas-secrets-activate.log activate_secrets ||
  fail "an unhealthy V2 application made secret activation fail"
python3 "$CONFIG_DIR/tests/vm/lifecycle-probe.py" recovered-failed
python3 "$CONFIG_DIR/tests/vm/lifecycle-probe.py" fail-outpost
post_swap_status=0
# Swap and rollback rename whole trees, so a restored tree keeps its identity.
previous_secret_tree="$(stat -c '%d:%i' /run/nas-secrets)"
# set +e does not suppress the ERR trap; an || list does.
# The rollback starts every protected service a second time.
retry_when_operation_busy /tmp/nas-secrets-post-swap-failure.log activate_secrets secretActivationRollback || post_swap_status=$?
[[ "$post_swap_status" -eq 71 ]] || { cat /tmp/nas-secrets-post-swap-failure.log >&2; fail "post-swap activation failure returned $post_swap_status"; }
grep -q 'outpost failed to restart' /tmp/nas-secrets-post-swap-failure.log || fail "post-swap failure was not the injected outpost failure"
[[ -f /run/nas-secrets/ready ]] || fail "rollback did not restore the previous secret tree"
[[ "$(stat -c '%d:%i' /run/nas-secrets)" == "$previous_secret_tree" ]] ||
  fail "rollback left a different secret tree in place of the previous one"
systemctl is-active --quiet nas-protected-services.target || fail "rollback left the protected target stopped"
python3 "$CONFIG_DIR/tests/vm/lifecycle-probe.py" recovered-failed
python3 "$CONFIG_DIR/tests/vm/lifecycle-probe.py" repair
wait_active nas-authentik-proxy-outpost.service
pass "V2 applications recover after same-boot activation and activation rollback; workload failure stays in V2 status"

log "Final state"
python3 "$CONFIG_DIR/tests/vm/oci-probe.py" verify --stage secret-reactivation
zpool status -x tank | grep -E 'pool .tank. is healthy|all pools are healthy' >/dev/null
systemctl --failed --no-legend --plain | grep -Ev '(^$|nas-health-alert@)' >/tmp/nas-failed-final || true
[[ ! -s /tmp/nas-failed-final ]] || { cat /tmp/nas-failed-final >&2; fail "unexpected failed units remain"; }
printf '\nALL NIXOS NAS VM TESTS PASSED\n'
