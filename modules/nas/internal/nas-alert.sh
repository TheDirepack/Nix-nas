set -euo pipefail
umask 077

queue="$NAS_ALERT_QUEUE"
flush_only=false
if [[ "${1:-}" == --flush ]]; then
  flush_only=true
else
  title="${1:-NAS alert on $NAS_ALERT_HOST}"
  body="${2:-See journalctl on $NAS_ALERT_HOST.}"
  if [[ "$title" == *$'\r'* || "$title" == *$'\n'* || ${#title} -gt 200 ]]; then
    echo "Alert titles must be one line and at most 200 characters." >&2
    exit 2
  fi
fi

install -d -m 0700 "$queue"
exec 9>"$queue/lock"
flock 9
if ! "$flush_only"; then
  entry="$(mktemp "$queue/$(date +%s%N).XXXXXX")"
  printf '%s\n%s (at %s)' "$title" "$body" "$(date '+%F %T')" > "$entry"
  mv -- "$entry" "$entry.pending"
fi

shopt -s nullglob
queued=("$queue"/*.pending)
# Keep the earliest alerts and the current state if the NAS stays locked.
excess=$(( ${#queued[@]} - 500 ))
if (( excess > 0 )); then
  echo "The alert queue is full; $excess alerts from its middle are dropped." >&2
  rm -f -- "${queued[@]:250:excess}"
  queued=("${queued[@]:0:250}" "${queued[@]:250+excess}")
fi

post_alertmanager() {
  local file=$1 id=${1##*/} title=$2
  jq -cn --arg event_id "${id%.alertmanager.pending}" --arg host "$NAS_ALERT_HOST" \
    --arg title "$title" --arg ends_at "$(date -u -d '24 hours' '+%FT%TZ')" --rawfile entry "$file" '
    [{labels: {alertname: "NasEvent", host: $host, severity: "warning", event_id: $event_id},
      annotations: {summary: $title, description: ($entry | ltrimstr($title + "\n"))},
      endsAt: $ends_at}]
  ' | curl --noproxy '*' --silent --show-error --output /dev/null --fail --max-time 5 \
    --header 'Content-Type: application/json' --data-binary @- "$NAS_ALERTMANAGER_URL"
}

post_ntfy() {
  local file=$1 title=$2 password topic
  password="$(cat "$NAS_ALERT_SECRETS/ntfy-admin-password")" || return 1
  topic="$(cat "$NAS_ALERT_SECRETS/ntfy-topic")" || return 1
  if [[ -z "$password" || ! "$topic" =~ ^[A-Za-z0-9_-]+$ ]]; then
    echo "ntfy runtime credentials are empty or invalid." >&2
    return 1
  fi
  # curl reads a quoted value with backslash escapes. Keep both credentials off argv.
  password="${password//\\/\\\\}"
  password="${password//\"/\\\"}"
  tail -n +2 "$file" | curl --noproxy '*' --silent --show-error --output /dev/null --fail --max-time 15 \
    --config <(printf 'url = "%s/%s"\nuser = "admin:%s"\n' "$NAS_ALERT_NTFY_URL" "$topic" "$password") \
    --header "Title: $title" --header "Tags: warning" --data-binary @-
}

result=0
for pending in "${queued[@]}"; do
  IFS= read -r title < "$pending"
  if systemctl is-active --quiet alertmanager.service; then
    original="$pending"
    if [[ "$pending" != *.alertmanager.pending ]]; then
      # A timed-out request may already have been accepted. Retry with the same
      # Alertmanager labels and keep this entry out of the direct ntfy fallback.
      submitted="${pending%.pending}.alertmanager.pending"
      mv -- "$pending" "$submitted"
      pending="$submitted"
    fi
    if post_alertmanager "$pending" "$title"; then
      rm -- "$pending"
      continue
    else
      status=$?
    fi
    # Connection refused means this attempt could not have sent the event.
    if [[ "$status" == 7 && "$pending" != "$original" ]]; then
      mv -- "$pending" "$original"
      pending="$original"
    else
      echo "Alertmanager has not acknowledged the alert; it stays queued." >&2
      result=1
      break
    fi
  fi
  if [[ "$pending" == *.alertmanager.pending ]]; then
    continue
  elif [[ ! -r "$NAS_ALERT_SECRETS/ntfy-admin-password" || ! -r "$NAS_ALERT_SECRETS/ntfy-topic" ]]; then
    if ! "$flush_only"; then
      echo "Alertmanager and ntfy credentials are unavailable; the alert stays queued." >&2
    fi
    break
  elif ! post_ntfy "$pending" "$title"; then
    echo "ntfy did not acknowledge the alert; it stays queued." >&2
    result=1
    break
  fi
  rm -- "$pending"
done
# Producers only need to know whether their event was safely queued.
if "$flush_only"; then
  exit "$result"
fi
