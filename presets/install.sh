#!/usr/bin/env bash
# Install an application from its preset, or show how it differs from the installed copy.
# The Nix package sets the variables that start with NAS_PRESET_.
set -euo pipefail

die() {
  printf 'nas-install-preset: %s\n' "$*" >&2
  exit 1
}

presets=${NAS_PRESET_DIRECTORY:?}
root=${NAS_PRESET_ROOT:?}       # /tank
dataset=${NAS_PRESET_DATASET:?} # tank/nas
public_host=${NAS_PRESET_PUBLIC_HOST:?}
apps=${NAS_PRESET_APPS:-/var/lib/nas-control/apps}

show_diff=false
if [[ "${1:-}" == --diff ]]; then
  show_diff=true
  shift
fi
if (($# != 1)) || [[ "$1" == -* ]]; then
  echo "Usage: nas-install-preset [--diff] APPLICATION"
  echo "Presets: $(cd -- "$presets" && printf '%s ' */service.yaml | sed 's|/service.yaml||g')"
  exit 2
fi
app=$1
[[ "$app" =~ ^[a-z][a-z0-9-]*$ && -f "$presets/$app/service.yaml" ]] || die "there is no preset $app"

# A name in the network of the home has two parts, because many computers look up no others there.
host=${public_host%%:*}
port=${public_host#"$host"}
if [[ "$host" == *.local ]]; then
  host="$app.local"
else
  host="$app.$host"
fi

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

# The files of a preset work as they are on a NAS with the default names.
render() {
  sed -e "s|/tank/|$root/|g" -e "s|tank/nas/|$dataset/|g" \
    -e "s|https://$app\.local/|https://$host$port/|g" -e "s|\b$app\.local\b|$host|g" "$presets/$app/$1"
}
render service.yaml >"$work/service.yaml"

nas-managed-services-control document >"$work/document.json"
installed="$(jq -r --arg app "$app" '.files[] | select(.application == $app).yaml' "$work/document.json")"

if $show_diff; then
  [[ -n "$installed" ]] || die "$app is not installed"
  printf '%s\n' "$installed" >"$work/installed.yaml"
  status=0
  diff -u --label "installed $app" --label "preset $app" "$work/installed.yaml" "$work/service.yaml" || status=$?
  if [[ -f "$presets/$app/compose.yaml" && -f "$apps/$app/compose.yaml" ]]; then
    # The secret of the installed copy stays out of the output.
    render compose.yaml >"$work/compose.yaml"
    secret=""
    [[ ! -f "$apps/$app/secret" ]] || secret="$(<"$apps/$app/secret")"
    diff -u --label "installed compose.yaml" --label "preset compose.yaml" \
      <(sed "s|${secret:-@SECRET@}|@SECRET@|g" "$apps/$app/compose.yaml") "$work/compose.yaml" || status=$?
  fi
  ((status < 2)) || exit "$status"
  exit 0
fi

[[ -z "$installed" ]] || die "$app is already installed; see the changes of the preset with --diff"
jq -e '.split' "$work/document.json" >/dev/null || die "the desired state is one file; run nas-managed-services-control split first"
mountpoint --quiet -- "$root" || die "$root is not mounted; unlock the NAS first"
nas-v2 compile-snapshot <"$work/service.yaml" >"$work/compiled.json"

# create_dataset PATH NAME: also creates what is missing between the dataset of the NAS and this one
create_dataset() {
  local name=$dataset path=$root part
  [[ "$1" == "$root/${2#"$dataset"/}" ]] || die "the path $1 does not belong to the dataset $2"
  while IFS= read -r part; do
    name+=/$part path+=/$part
    ! zfs list -H "$name" >/dev/null 2>&1 || continue
    [[ -z "$(ls -A -- "$path" 2>/dev/null)" ]] || die "a new dataset at $path would hide the files that are there"
    zfs create "$name"
    chmod 0700 -- "$path"
  done < <(tr / '\n' <<<"${2#"$dataset"/}")
}

# Datasets come before the directories below them.
while IFS=$'\t' read -r resource path name; do
  if [[ -n "$name" ]]; then
    create_dataset "$path" "$name"
  elif [[ -d "$path" ]]; then
    continue
  else
    (umask 077 && mkdir -p -- "$path")
  fi
  if [[ "$path" == "$root/shares/"* ]]; then
    chown --reference="${path%/*}" -- "$path"
    chmod --reference="${path%/*}" -- "$path"
  else
    # The users of the container need to enter it; nobody else gets this far.
    chmod 0755 -- "$path"
  fi
  if [[ -d "$presets/$app/files/$resource" && -z "$(ls -A -- "$path")" ]]; then
    cp -RT --no-preserve=mode,ownership -- "$presets/$app/files/$resource" "$path"
  fi
done < <(jq -r '.effective.storageResources | to_entries | sort_by(.value.dataset == null)[] | [.key, .value.path, .value.dataset // ""] | @tsv' "$work/compiled.json")

# A second attempt keeps the secret, because the database knows the first one.
install -d -m 0700 "$apps/$app"
if [[ ! -s "$apps/$app/secret" ]]; then
  (umask 077 && od -An -N32 -tx1 /dev/urandom | tr -d ' \n' >"$apps/$app/secret")
fi
if [[ -f "$presets/$app/compose.yaml" ]]; then
  render compose.yaml | sed "s|@SECRET@|$(<"$apps/$app/secret")|g" >"$work/compose.yaml"
  install -m 0600 "$work/compose.yaml" "$apps/$app/compose.yaml"
fi

echo "Starting $app. The first start downloads its images."
nas-managed-services-control replace-document "$work/service.yaml" "$(jq -r .revision "$work/document.json")" "$app" >"$work/result.json"
echo "$app is installed: https://$host$port/"
echo
cat "$presets/$app/after.txt" 2>/dev/null || true
