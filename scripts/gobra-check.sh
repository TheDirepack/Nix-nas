#!/usr/bin/env bash
# Gobra verification of every Go package that opts in with a gobra.json job file.
set -euo pipefail
self="$(cd -- "$(dirname -- "$0")" && pwd)/$(basename -- "$0")"
cd "$(dirname "$self")/../go"

image="ghcr.io/viperproject/gobra:v26.09@sha256:5e96431b06c2e6209aa767df9153bb4cf8b2620598598f1d7d3f3a74c09c14f9"

# A diverging proof would otherwise run until the CI job is cancelled, which
# discards the log that names it.
proof_timeout="${NAS_GOBRA_TIMEOUT:-900}"
if [[ ! "$proof_timeout" =~ ^[1-9][0-9]*$ ]]; then
  printf 'gobra-check: NAS_GOBRA_TIMEOUT must be a positive number of seconds\n' >&2
  exit 2
fi

# Prints every package with a proof job.
proof_jobs() {
  find . -path ./verification -prune -o -name gobra.json -printf '%h\n' | sed 's|^\./||' | sort
}

# A proof is reusable while everything that the verifier reads is unchanged: the
# package, the contracts of what it imports, the stubs that it uses, the job
# configuration and the verifier build.
proof_key() {
  local native verifier=$image
  if [[ "${NAS_GOBRA_RUNTIME:-auto}" != docker ]] && native=$(command -v gobra); then
    native=$(sha256sum -- "$native") || return
    verifier=${native%% *}
  fi
  python3 -I "$(dirname "$self")/gobra-key.py" "$1" "$verifier"
}

# --shard I/N proves the packages packed into shard I of N. Every shard computes
# the same packing. --list-shard only prints the packages of a shard.
#
# scripts/gobra-weights holds the CI seconds of each proof. It only balances the
# shards, so it is no input of proof_key; a package without a weight counts as a
# minute.
#
# --collect DIRECTORY gathers the reports of all shards below DIRECTORY into
# NAS_GOBRA_CACHE_DIR. It fails when a package has no proof of the present inputs.
#
# NAS_GOBRA_REPORT is the absolute path of a file that gets one line per
# package: its name, proved, cached or failed, the seconds of the proof,
# proof_key, and when and in which CI run it was proved.
if [[ "${1:-}" == --collect ]]; then
  if (($# != 2)) || [[ ! -d "$2" || -z "${NAS_GOBRA_CACHE_DIR:-}" ]]; then
    printf 'usage: NAS_GOBRA_CACHE_DIR=DIRECTORY gobra-check.sh --collect REPORTS\n' >&2
    exit 2
  fi
  mkdir -p -- "$NAS_GOBRA_CACHE_DIR"
  declare -A proved=()
  while IFS=$'\t' read -r package result seconds key origin; do
    [[ "$result" == proved || "$result" == cached ]] || continue
    [[ "$key" =~ ^[0-9a-f]{64}$ ]] || continue
    proved["$package $key"]=1
    printf '%s %s\n' "$seconds" "$origin" >"$NAS_GOBRA_CACHE_DIR/$key"
  done < <(find "$2" -type f -name '*.tsv' -exec cat {} +)
  packages=$("$self" --list-shard 0/1)
  missing=0
  while read -r package; do
    key=$(proof_key "$package")
    if [[ ! -v proved["$package $key"] ]]; then
      printf 'gobra-check: no shard proved %s (%s)\n' "$package" "$key" >&2
      missing=1
    fi
  done <<<"$packages"
  find "$NAS_GOBRA_CACHE_DIR" -type f -mtime +30 -delete
  exit "$missing"
fi

if [[ "${1:-}" == --shard || "${1:-}" == --list-shard ]]; then
  if (($# != 2)) || [[ ! "$2" =~ ^([0-9]+)/([1-9][0-9]*)$ ]] || ((BASH_REMATCH[1] >= BASH_REMATCH[2])); then
    printf 'usage: gobra-check.sh %s INDEX/COUNT\n' "$1" >&2
    exit 2
  fi
  index=${BASH_REMATCH[1]} count=${BASH_REMATCH[2]}
  declare -A weights=() remaining=()
  while read -r package seconds; do
    weights["$package"]=$seconds
  done <"$(dirname "$self")/gobra-weights"
  if ! discovered=$(proof_jobs) || [[ -z "$discovered" ]]; then
    printf 'gobra-check: could not discover proof jobs\n' >&2
    exit 2
  fi
  mapfile -t packages <<<"$discovered"
  for package in "${packages[@]}"; do
    remaining["$package"]=1
  done
  if ! ordered=$(for package in "${packages[@]}"; do
    printf '%d\t%s\n' "${weights[$package]:-60}" "$package"
  done | sort -t $'\t' -k1,1nr -k2,2); then
    printf 'gobra-check: could not order the proofs\n' >&2
    exit 2
  fi
  declare -a load=()
  for ((shard = 0; shard < count; shard++)); do
    load[shard]=0
  done
  assigned=()
  while IFS=$'\t' read -r seconds package; do
    if [[ ! "$seconds" =~ ^[1-9][0-9]*$ || -z "$package" || ! -v remaining["$package"] ]]; then
      printf 'gobra-check: invalid or duplicate package in shard plan\n' >&2
      exit 2
    fi
    unset 'remaining[$package]'
    lightest=0
    for ((shard = 1; shard < count; shard++)); do
      ((load[shard] < load[lightest])) && lightest=$shard
    done
    load[lightest]=$((load[lightest] + seconds))
    ((lightest == index)) && assigned+=("$package")
  done <<<"$ordered"
  if ((${#remaining[@]} != 0)); then
    printf 'gobra-check: shard plan omitted packages\n' >&2
    exit 2
  fi
  if [[ "$1" == --list-shard ]]; then
    ((${#assigned[@]} == 0)) || printf '%s\n' "${assigned[@]}"
    exit
  fi
  cache_dir="${NAS_GOBRA_CACHE_DIR:-}"
  if [[ -n "$cache_dir" ]]; then
    mkdir -p -- "$cache_dir"
  fi
  report="${NAS_GOBRA_REPORT:-/dev/null}"
  : >"$report"
  shard_failed=0
  for package in ${assigned[@]+"${assigned[@]}"}; do
    key=$(proof_key "$package")
    if [[ -n "$cache_dir" && -s "$cache_dir/$key" ]]; then
      touch -- "$cache_dir/$key"
      read -r seconds origin <"$cache_dir/$key"
      printf 'gobra-check: %s cached: proved %s in %ss from identical inputs (%s)\n' "$package" "$origin" "$seconds" "$key"
      printf '%s\tcached\t%s\t%s\t%s\n' "$package" "$seconds" "$key" "$origin" >>"$report"
      continue
    fi
    started=$SECONDS
    rc=0 result=proved
    "$self" "$package" || rc=$?
    seconds=$((SECONDS - started))
    origin="$(date -u +%Y-%m-%dT%H:%MZ) run ${GITHUB_RUN_ID:-local}"
    if ((rc != 0)); then
      shard_failed=1 result=failed
    elif [[ -n "$cache_dir" ]]; then
      printf '%s %s\n' "$seconds" "$origin" >"$cache_dir/$key"
    fi
    printf 'gobra-check: %s %s: status %d after %ds (%s)\n' "$package" "$result" "$rc" "$seconds" "$key"
    printf '%s\t%s\t%s\t%s\t%s\n' "$package" "$result" "$seconds" "$key" "$origin" >>"$report"
  done
  exit "$shard_failed"
fi

runtime="${NAS_GOBRA_RUNTIME:-}"
if [[ -z "$runtime" ]]; then
  for candidate in gobra podman docker; do
    if command -v "$candidate" >/dev/null 2>&1; then
      runtime="$candidate"
      [[ "$candidate" != gobra ]] || runtime=native
      break
    fi
  done
fi
if [[ -z "$runtime" ]]; then
  printf 'gobra-check: gobra, podman or docker is required\n' >&2
  exit 2
fi
case "$runtime" in
  native) executable=gobra ;;
  podman|docker) executable="$runtime" ;;
  *) printf 'gobra-check: invalid NAS_GOBRA_RUNTIME: %s\n' "$runtime" >&2; exit 2 ;;
esac
if ! command -v "$executable" >/dev/null 2>&1; then
  printf 'gobra-check: %s is not available\n' "$executable" >&2
  exit 2
fi

jobs="${NAS_GOBRA_JOBS:-1}"
if [[ ! "$jobs" =~ ^[1-9][0-9]*$ ]]; then
  printf 'gobra-check: NAS_GOBRA_JOBS must be a positive integer\n' >&2
  exit 2
fi

mapfile -t packages < <(proof_jobs)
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

if [[ "$runtime" != native ]] && ! "$runtime" image inspect "$image" >/dev/null 2>&1; then
  for attempt in 1 2 3; do
    "$runtime" pull --quiet "$image" >/dev/null && break
    ((attempt < 3)) || { printf 'gobra-check: could not fetch %s\n' "$image" >&2; exit 1; }
    sleep 10
  done
fi

# The verifier sometimes hangs right after its start. One more run tells that
# apart from a proof that diverges.
verify_job() {
  local attempt rc
  local command=(timeout --kill-after=30 "$proof_timeout")
  if [[ "$runtime" == native ]]; then
    command+=(env JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-Xss128m" gobra --config "$PWD/$1")
  else
    command+=("$runtime" run --rm --init --network=none -w /src -v "$PWD:/src:ro"
      --entrypoint java "$image" -Xss128m -jar /gobra/gobra.jar --config "/src/$1")
  fi
  for attempt in 1 2; do
    rc=0
    "${command[@]}" || rc=$?
    ((rc == 124 || rc == 137)) || break
    printf 'gobra-check: %s did not finish within %ss (attempt %d of 2)\n' "$1" "$proof_timeout" "$attempt"
  done
  return "$rc"
}

failed=0
if ((jobs == 1 || ${#packages[@]} <= 1)); then
  for package in "${packages[@]}"; do
    printf '== gobra: %s\n' "$package"
    verify_job "$package" || failed=1
  done
  exit "$failed"
fi

run_log_dir=$(mktemp -d)
trap 'rm -rf -- "$run_log_dir"' EXIT
declare -a pids=() logs=()
running=0
for idx in "${!packages[@]}"; do
  logs+=("$run_log_dir/$idx.log")
  verify_job "${packages[$idx]}" >"${logs[$idx]}" 2>&1 &
  pids+=("$!")
  running=$((running + 1))
  if ((running >= jobs)); then
    wait -n || true
    running=$((running - 1))
  fi
done
for idx in "${!packages[@]}"; do
  rc=0
  wait "${pids[$idx]}" || rc=$?
  printf '== gobra: %s\n' "${packages[$idx]}"
  cat "${logs[$idx]}"
  ((rc == 0)) || failed=1
done
exit "$failed"
