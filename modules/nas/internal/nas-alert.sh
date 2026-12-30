set -euo pipefail
umask 077

# Files of the queue. Alertmanager keeps alerts in memory only, so an entry stays
# on disk until it expires there.
#   ID.pending                      not sent yet
#   ID.direct.pending               for ntfy only
#   ID.EXPIRY.alertmanager.pending  perhaps accepted by Alertmanager
#   ID.EXPIRY.submitted             accepted by Alertmanager
#   alertmanager-instance           the start of Alertmanager that has all submitted entries
queue="$NAS_ALERT_QUEUE"
lifetime=86400

mode=send
suffix=pending
case "${1:-}" in
  --flush) mode=flush ;;
  --test)
    mode="test"
    title="Test alert"
    body="Alerts of $NAS_ALERT_HOST reach this device."
    ;;
  --unit-failed)
    unit="${2:?missing unit}"
    title="NAS health check failed: $unit"
    title="${title:0:200}"
    body="The systemd unit $unit failed on $NAS_ALERT_HOST. Review it in Cockpit or with journalctl -u $unit."
    # These units carry the alerts of all others. Their own cannot depend on them.
    case "$unit" in
      alertmanager.service | alertmanager-ntfy.service | nas-alertmanager-ntfy-config.service) suffix=direct.pending ;;
    esac
    ;;
  *)
    title="${1:-NAS alert on $NAS_ALERT_HOST}"
    body="${2:-See journalctl on $NAS_ALERT_HOST.}"
    ;;
esac
if [[ "$mode" != flush && ( "$title" == *[[:cntrl:]]* || ${#title} -gt 200 ) ]]; then
  echo "Alert titles must be one line without control characters and at most 200 characters." >&2
  exit 2
fi

entry_text() { printf '%s\n%s (at %s)' "$title" "$body" "$(date '+%F %T')"; }

# Returns 0 if the receiver accepted the request, 2 if it never will, 7 if
# nothing was sent, and 1 if a later attempt can succeed.
post() {
  local status=0
  http_code="$(curl --noproxy '*' --silent --show-error --output /dev/null --write-out '%{http_code}' "$@")" || status=$?
  case "$http_code" in
    2??) return 0 ;;
    400 | 413 | 422) return 2 ;;
  esac
  if (( status == 7 )); then return 7; fi
  if (( status == 0 )); then echo "The receiver answered with HTTP status $http_code." >&2; fi
  return 1
}

# usage: alert_json TITLE ID EXPIRY <ENTRY
alert_json() {
  jq -Rsc --arg title "$1" --arg event_id "$2" --argjson expiry "$3" \
    --argjson lifetime "$lifetime" --arg host "$NAS_ALERT_HOST" '
    [{labels: {alertname: "NasEvent", host: $host, severity: "warning", event_id: $event_id},
      annotations: {summary: $title, description: (split("\n")[1:] | join("\n"))},
      startsAt: ($expiry - $lifetime | todate), endsAt: ($expiry | todate)}]'
}

post_alertmanager() {
  local payload
  payload="$(alert_json "$@")" || return 1
  post --max-time 5 --header 'Content-Type: application/json' --data-binary @- "$NAS_ALERTMANAGER_URL" <<<"$payload"
}

# The bridge answers only after ntfy did, unlike Alertmanager.
post_bridge() {
  local payload
  payload="$(alert_json "$@" | jq -c '{version: "4", status: "firing", receiver: "nas-events",
    alerts: map(. + {status: "firing"})}')" || return 1
  post --max-time 30 --header 'Content-Type: application/json' --data-binary @- "$NAS_ALERT_BRIDGE_URL" <<<"$payload"
}

have_ntfy_credentials() {
  [[ -r "$NAS_ALERT_SECRETS/ntfy-admin-password" && -r "$NAS_ALERT_SECRETS/ntfy-topic" ]]
}

# usage: post_ntfy TITLE <ENTRY
post_ntfy() {
  local title=$1 password topic
  password="$(cat "$NAS_ALERT_SECRETS/ntfy-admin-password")" || return 1
  topic="$(cat "$NAS_ALERT_SECRETS/ntfy-topic")" || return 1
  if [[ -z "$password" || ! "$topic" =~ ^[A-Za-z0-9_-]+$ ]]; then
    echo "ntfy runtime credentials are empty or invalid." >&2
    return 1
  fi
  # curl reads a quoted value with backslash escapes. Keep both credentials off argv.
  password="${password//\\/\\\\}"
  password="${password//\"/\\\"}"
  post --max-time 15 \
    --config <(printf 'url = "%s/%s"\nuser = "admin:%s"\n' "$NAS_ALERT_NTFY_URL" "$topic" "$password") \
    --header "Title: $title" --header "Tags: warning" --data-binary @- < <(tail -n +2)
}

# Alertmanager accepts alerts that it cannot deliver without the bridge.
running=false
routed=false
if systemctl is-active --quiet alertmanager.service; then
  running=true
  if systemctl is-active --quiet alertmanager-ntfy.service; then routed=true; fi
fi

if [[ "$mode" == test ]]; then
  if "$routed"; then
    entry_text | post_bridge "$title" test "$(( $(date +%s) + lifetime ))" && exit 0
  elif have_ntfy_credentials; then
    entry_text | post_ntfy "$title" && exit 0
  else
    echo "Alertmanager and ntfy credentials are unavailable. Is the NAS locked?" >&2
  fi
  echo "The test alert was not delivered." >&2
  exit 1
fi

install -d -m 0700 "$queue"
# Before the lock: a slow delivery holds it, and the caller may not live that long.
if [[ "$mode" == send ]]; then
  draft="$(mktemp "$queue/$(date +%s%N).XXXXXX")"
  entry_text > "$draft"
  sync -- "$draft" || true
  mv -- "$draft" "$draft.$suffix"
  sync -- "$queue" || true
fi
exec 9>"$queue/lock"
flock 9

now="$(date +%s)"
result=0
shopt -s nullglob
queued=("$queue"/*.pending)
submitted=("$queue"/*.submitted)
# Keep the earliest alerts and the current state if the NAS stays locked.
excess=$(( ${#queued[@]} - 500 ))
if (( excess > 0 )); then
  echo "The alert queue is full; $excess alerts from its middle are dropped." >&2
  rm -f -- "${queued[@]:250:excess}"
  queued=("${queued[@]:0:250}" "${queued[@]:250+excess}")
fi
# Alertmanager had the most time to deliver the earliest of these.
excess=$(( ${#submitted[@]} - 500 ))
if (( excess > 0 )); then
  rm -f -- "${submitted[@]:0:excess}"
  submitted=("${submitted[@]:excess}")
fi

read_title() {
  IFS= read -r title < "$entry" || [[ -n "$title" ]] || title="NAS alert on $NAS_ALERT_HOST"
  title="${title//[[:cntrl:]]/ }"
}

rename_entry() {
  mv -- "$entry" "$queue/$1"
  entry="$queue/$1"
}

# Splits ID.EXPIRY.STATE. An entry that ran out while Alertmanager did not have it
# gets a new period: Alertmanager ignores an alert from the past.
read_expiry() {
  local state=$1
  id="${entry##*/}"
  id="${id%."$state"}"
  if [[ "$id" =~ ^(.+)\.([1-9][0-9]*)$ ]]; then
    id="${BASH_REMATCH[1]}"
    expiry="${BASH_REMATCH[2]}"
  else
    expiry=0
  fi
  if (( expiry <= now )); then
    expiry=$(( now + lifetime ))
    rename_entry "$id.$expiry.$state"
  fi
}

drop_rejected() {
  echo "$1 rejected an alert with HTTP status $http_code. It is dropped: $title" >&2
  rm -- "$entry"
}

if "$running"; then
  instance="$(systemctl show --property=InvocationID --value alertmanager.service)" || instance=""
  if [[ -n "$instance" && "$(cat "$queue/alertmanager-instance" 2>/dev/null)" == "$instance" ]]; then
    for entry in "${submitted[@]}"; do
      expiry="${entry%.submitted}"
      expiry="${expiry##*.}"
      if [[ "$expiry" =~ ^[1-9][0-9]*$ ]] && (( expiry <= now )); then rm -- "$entry"; fi
    done
  else
    # Its log of notifications survives a restart, so it does not repeat what it
    # delivered.
    complete=true
    for entry in "${submitted[@]}"; do
      read_expiry submitted
      read_title
      status=0
      post_alertmanager "$title" "$id" "$expiry" < "$entry" || status=$?
      case "$status" in
        0) ;;
        2) drop_rejected Alertmanager ;;
        *)
          echo "Alertmanager did not take back its alerts after a restart; they stay on disk." >&2
          complete=false
          # It has no listener yet right after its start.
          if (( status != 7 )); then result=1; fi
          break
          ;;
      esac
    done
    if "$complete"; then printf '%s\n' "$instance" > "$queue/alertmanager-instance"; fi
  fi
fi

ntfy_works=true
for entry in "${queued[@]}"; do
  if [[ ! -s "$entry" ]]; then
    echo "An alert without content is dropped, probably after a power loss: ${entry##*/}" >&2
    rm -- "$entry"
    continue
  fi
  read_title
  if [[ "$entry" == *.alertmanager.pending ]]; then
    # A request without an answer may have been accepted. Repeat it with the same
    # labels, and never send this entry to ntfy as well.
    if ! "$routed"; then continue; fi
    attempted=true
    read_expiry alertmanager.pending
  else
    attempted=false
  fi
  if "$routed" && [[ "$entry" != *.direct.pending ]]; then
    if ! "$attempted"; then
      id="${entry##*/}"
      id="${id%.pending}"
      expiry=$(( now + lifetime ))
      rename_entry "$id.$expiry.alertmanager.pending"
    fi
    status=0
    post_alertmanager "$title" "$id" "$expiry" < "$entry" || status=$?
    case "$status" in
      0)
        rename_entry "$id.$expiry.submitted"
        continue
        ;;
      2)
        drop_rejected Alertmanager
        continue
        ;;
    esac
    routed=false
    if (( status != 7 )) || "$attempted"; then
      echo "Alertmanager has not acknowledged the alert; it stays queued." >&2
      result=1
      continue
    fi
    rename_entry "$id.pending"
  fi

  if ! "$ntfy_works"; then continue; fi
  if ! have_ntfy_credentials; then
    ntfy_works=false
    if [[ "$mode" == send ]]; then
      echo "Alertmanager and ntfy credentials are unavailable; the alert stays queued." >&2
    fi
    continue
  fi
  status=0
  post_ntfy "$title" < "$entry" || status=$?
  case "$status" in
    0) rm -- "$entry" ;;
    2) drop_rejected ntfy ;;
    *)
      echo "ntfy did not acknowledge the alert; it stays queued." >&2
      ntfy_works=false
      result=1
      ;;
  esac
done
# Producers only need to know whether their event was safely queued.
if [[ "$mode" == flush ]]; then
  exit "$result"
fi
