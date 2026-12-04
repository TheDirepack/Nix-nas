#!/usr/bin/env bash
# Gobra verification of every Go package that opts in with a gobra.json job file.
set -euo pipefail
cd "$(dirname "$0")/../go"

image="ghcr.io/viperproject/gobra:v26.09@sha256:5e96431b06c2e6209aa767df9153bb4cf8b2620598598f1d7d3f3a74c09c14f9"

runtime="${NAS_GOBRA_RUNTIME:-}"
if [[ -z "$runtime" ]]; then
  for candidate in podman docker; do
    if command -v "$candidate" >/dev/null 2>&1; then
      runtime="$candidate"
      break
    fi
  done
fi
if [[ -z "$runtime" ]]; then
  printf 'gobra-check: podman or docker is required\n' >&2
  exit 2
fi

check_negative=0
if [[ "${1:-}" == "--check-negative" ]]; then
  check_negative=1
  shift
  if (($#)); then
    printf 'gobra-check: --check-negative only verifies internal/v2request\n' >&2
    exit 2
  fi
  set -- internal/v2request
fi

mapfile -t packages < <(find . -path ./verification -prune -o -name gobra.json -printf '%h\n' | sed 's|^\./||' | sort)
if ((${#packages[@]} == 0)); then
  printf 'gobra-check: no package declares a gobra.json job\n' >&2
  exit 1
fi

if (($#)); then
  for requested in "$@"; do
    found=0
    for package in "${packages[@]}"; do
      if [[ "$requested" == "$package" ]]; then
        found=1
        break
      fi
    done
    if ((!found)); then
      printf 'gobra-check: unknown verification job %s\n' "$requested" >&2
      exit 2
    fi
  done
  packages=("$@")
fi

verify_job() (
  cd -- "$1" || exit
  # The image entrypoint resolves gobra.jar relative to /gobra; config mode
  # resolves project_root against the working directory, so run from /src.
  "$runtime" run --rm --network=none -w /src -v "$PWD:/src:ro" \
    --entrypoint java "$image" -Xss128m -jar /gobra/gobra.jar \
    --config "/src/$2"
)

source_root="$PWD"
if ((check_negative)); then
  fixture_root=$(mktemp -d)
  trap 'rm -rf -- "$fixture_root"' EXIT
  source_root="$fixture_root/source"
  cp -R internal/v2request "$fixture_root/baseline"
  mkdir -p "$source_root/internal"
  cp -R "$fixture_root/baseline" "$source_root/internal/v2request"
  cp -R gobra-mod.json go.mod go.sum verification "$source_root/"
fi

failed=0
for package in "${packages[@]}"; do
  printf '== gobra: %s\n' "$package"
  verify_job "$source_root" "$package" || failed=1
done

if ((check_negative && !failed)); then
  declare -A checked_sources=()
  check_mutation() {
    local source="$1" edit="$2" assertion="$3" log="$fixture_root/$1.log"
    local original="$fixture_root/baseline/$source.go" candidate="$source_root/internal/v2request/$source.go"
    sed "$edit" "$original" >"$candidate"
    printf '== gobra: deliberate violation in %s.go\n' "$source"
    if cmp -s "$original" "$candidate"; then
      printf 'gobra-check: mutation matched no code in %s.go\n' "$source" >&2
      failed=1
      return
    fi
    if verify_job "$source_root" internal/v2request >"$log" 2>&1; then
      printf 'gobra-check: verifier unexpectedly accepted the mutation in %s.go\n' "$source" >&2
      failed=1
    fi
    cat "$log"
    if ! grep -Eq "/${source}\.go:[0-9]+:[0-9]+> Postcondition might not hold" "$log" ||
      ! grep -Fq "$assertion" "$log" ||
      ! grep -Eq 'Gobra found 1 errors?\.' "$log"; then
      printf 'gobra-check: expected only the targeted postcondition error in %s.go\n' "$source" >&2
      failed=1
    fi
    checked_sources["$source"]=1
    cp "$original" "$candidate"
  }

  check_mutation session 's/len(value) > 48/len(value) > 49/' 'valid ==> 1 <= len(value) && len(value) <= 48'
  check_mutation rollback 's/return claimed && persisted/return claimed/' 'allowed == (claimed && persisted)'
  check_mutation rollback 's/(state != RollbackArmed || !commandMatches)/state != RollbackArmed/' 'claimed == (!recordExists || (state == RollbackArmed && commandMatches))'
  check_mutation publication 's/return compiled != "" && compiled == observed/return compiled != ""/' 'matches == (compiled != "" && compiled == observed)'
  check_mutation limits 's/return remaining - 1, NodeAccepted/return remaining, NodeAccepted/' 'decision == NodeAccepted ==> next == remaining-1'
  check_mutation cockpit 's/^\([[:space:]]*r.AuthMode == "identity"\) && r.Capability == "admin"$/\1/' 'permitted == (r.Service == "cockpit"'
  check_mutation firewall "s/|| name\[2\] != '2'//" "owned ==> len(name) == 16"
  check_mutation blueprint "s/|| slug\[2\] != '-'//" "owned ==> 4 <= len(slug)"
  check_mutation directive 's/return true/return false/' 'value[i] != 13) ==> safe'
  check_mutation systemd "s/ || value\[0\] == '-'//" "allowed ==> len(value) >= 1 && value[0] != '-'"
  check_mutation install 's/return LinkNewProjection/return RenameProjection/' 'unpublished && !remove ==> operation == LinkNewProjection'
  for file in "$fixture_root/baseline/"*.go; do
    if grep -q '^// @ ensures' "$file"; then
      source=${file##*/}
      if [[ ! -v "checked_sources[${source%.go}]" ]]; then
        printf 'gobra-check: no negative control for %s\n' "$source" >&2
        failed=1
      fi
    fi
  done
fi
exit "$failed"
