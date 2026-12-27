#!/usr/bin/env bash
# Install presets from the catalogue, with the images that they name, and use the applications.
# usage: presets.sh PUBLIC_HOST
set -Eeuo pipefail

public_host=${1:?usage: presets.sh PUBLIC_HOST}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'printf "presets: line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

fail() { printf 'presets: %s\n' "$*" >&2; exit 1; }
wait_until() {
  local text=$1 deadline=$((SECONDS + 300))
  shift
  until "$@"; do
    ((SECONDS < deadline)) || fail "$text"
    sleep 2
  done
}

# as Cockpit does it: by_cockpit ACTION SOURCE [DIGEST]
by_cockpit() {
  jq -n --arg source "$2" --arg reviewed "${3:-}" '{$source, $reviewed}' | nas-cockpit-api "$1"
}

# install_preset APP [LINK]
install_preset() {
  local app=$1 link=${2:-} image digest
  # A registry on the internet may need a second attempt. That says nothing about the preset.
  while read -r image; do
    for attempt in 1 2 3; do
      ! timeout 600 podman pull --quiet "$image" >/dev/null || break
      ((attempt < 3)) || fail "the image $image cannot be downloaded"
      sleep 15
    done
  done < <(nas-preset review --json "$app" | jq -er '.images[]')
  if [[ -n "$link" ]]; then
    digest="$(by_cockpit preset-review "$link" | jq -er .digest)"
    by_cockpit preset-install "$link" "$digest" >/dev/null
  else
    nas-preset install --yes "$app"
  fi || {
    journalctl --boot --no-pager --lines=100 --unit="nas-v2-$app*" >&2 || true
    fail "the preset $app does not start"
  }
  (wait_until "the status does not call $app healthy" healthy "$app") || {
    nas-managed-services-control status | jq -c --arg app "$app" '.services[] | select(.id == $app)' >&2
    exit 1
  }
  [[ -z "$(nas-preset diff "$app")" ]] || fail "the installed copy of $app differs from its preset"
}
healthy() {
  nas-managed-services-control status |
    jq -e --arg app "$1" 'any(.services[]; .id == $app and .milestones.healthy == "yes")' >/dev/null
}

remove_preset() {
  local app=$1
  nas-managed-services-control remove-application "$(nas-managed-services-control document | jq -er .revision)" "$app" >/dev/null
  zfs destroy -r "tank/nas/apps/$app"
  rm -rf -- "/var/lib/nas-control/apps/$app"
}

# through Caddy, as a browser in the LAN: app_curl NAME ARGUMENT...
app_curl() {
  curl --silent --show-error --max-time 60 --cacert /run/nas-caddy-ca/ca-bundle.crt \
    --resolve "$1.local:443:127.0.0.1" "${@:2}"
}

name=${public_host%%:*}
[[ "$name" == *.local ]] || fail "this test needs a NAS with a name in .local"

by_cockpit presets "" | jq -e 'any(.presets[]; .id == "immich")' >/dev/null || fail "Cockpit does not list the presets"
install_preset immich
announced() { [[ "$(avahi-resolve --name -4 immich.local 2>/dev/null)" == immich.local* ]]; }
wait_until "the name of the application is not announced in the network" announced

immich() { app_curl immich "$@"; }
api=https://immich.local/api json='Content-Type: application/json'
immich_served() { immich --fail "$api/server/ping" >/dev/null 2>&1; }
wait_until "Caddy does not serve Immich under its name" immich_served
immich --fail "$api/server/features" | jq -e '.oauth and .smartSearch' >/dev/null || fail "Immich did not take the settings of the NAS"

# Immich reads the provider in Authentik to answer this.
sign_in_starts() {
  immich --header "$json" --data '{"redirectUri": "https://immich.local/auth/login"}' "$api/oauth/authorize" >"$work/sign-in" &&
    jq -e --arg host "https://$name" '.url | startswith($host) and contains("client_id=")' "$work/sign-in" >/dev/null 2>&1
}
wait_until "Immich cannot start the sign-in with the NAS" sign_in_starts

account='{"email": "admin@example.com", "name": "Admin", "password": "vm-immich-password"}'
immich --fail --header "$json" --data "$account" "$api/auth/admin-sign-up" >/dev/null
immich --fail --header "$json" --data "$account" "$api/auth/login" |
  jq -er '"header = \"Authorization: Bearer \(.accessToken)\""' >"$work/session"
python3 - "$work/photo.png" <<'PHOTO'
import struct
import sys
import zlib

rows = b"".join(b"\0" + b"".join(bytes((4 * x, 4 * y, 128)) for x in range(64)) for y in range(64))
with open(sys.argv[1], "wb") as photo:
    photo.write(b"\x89PNG\r\n\x1a\n")
    for kind, data in (
        (b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0)),
        (b"IDAT", zlib.compress(rows)),
        (b"IEND", b""),
    ):
        photo.write(struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data)))
PHOTO
photo="$(immich --fail --config "$work/session" --form "assetData=@$work/photo.png" \
  --form fileCreatedAt=2026-01-01T00:00:00Z --form fileModifiedAt=2026-01-01T00:00:00Z "$api/assets" | jq -er .id)"
# The database, the list of jobs and both directories work when this exists.
thumbnail() { immich --fail --config "$work/session" --output /dev/null "$api/assets/$photo/thumbnail" 2>/dev/null; }
wait_until "Immich makes no thumbnail of an uploaded photo" thumbnail
[[ -n "$(find /tank/apps/immich/library/upload -name '*.png')" ]] || fail "the photo is not in the dataset of the library"
! runuser -u nobody -- ls /tank/apps/immich >/dev/null 2>&1 || fail "every user of the NAS can read the photos"

remove_preset immich
gone() { ! announced; }
wait_until "the name of a removed application is still announced" gone

install -d -m 2770 -o copyparty -g copyparty /tank/shares/media/Films
install -m 0660 -o copyparty -g copyparty "$work/photo.png" /tank/shares/media/Films/poster.png
install_preset jellyfin
jellyfin_served() { app_curl jellyfin --fail https://jellyfin.local/System/Info/Public 2>/dev/null | jq -e '.StartupWizardCompleted == false' >/dev/null; }
wait_until "Caddy does not serve Jellyfin under its name" jellyfin_served
podman exec systemd-nas-v2-jellyfin cat /media/Films/poster.png | cmp - "$work/photo.png" ||
  fail "Jellyfin cannot read the media of the shares"
! podman exec systemd-nas-v2-jellyfin sh -c 'touch /media/Films/new || chown 1 /config' 2>/dev/null ||
  fail "Jellyfin may change the shares, or the owner of files"
[[ -n "$(find /tank/apps/jellyfin/config -name '*.db')" ]] || fail "Jellyfin has no database"
remove_preset jellyfin
[[ -s /tank/shares/media/Films/poster.png ]] || fail "removing Jellyfin removed the media"
rm -r /tank/shares/media

install_preset home-assistant "$(sed -n "s|^export NAS_PRESET_CATALOGUE='\{0,1\}\(https:[^']*\).*|\1|p" "$(command -v nas-preset)")/presets/home-assistant.yaml"
home_served() { app_curl home-assistant --fail https://home-assistant.local/api/onboarding 2>/dev/null | jq -e 'any(.[]; .step == "user" and .done == false)' >/dev/null; }
# Home Assistant refuses a request of a proxy that it does not trust.
wait_until "Home Assistant does not accept requests through Caddy" home_served
app_curl home-assistant --fail https://home-assistant.local/api/onboarding/users --header "$json" --data '{"client_id": "https://home-assistant.local/", "name": "Admin",
  "username": "admin", "password": "vm-home-password", "language": "en"}' | jq -e .auth_code >/dev/null ||
  fail "the first account of Home Assistant cannot be created"
home_stored() { grep -qs admin /tank/apps/home-assistant/config/.storage/auth; }
wait_until "Home Assistant does not write into its dataset" home_stored
remove_preset home-assistant
