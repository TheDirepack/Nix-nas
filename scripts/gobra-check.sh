#!/usr/bin/env bash
# Gobra verification of every Go package that opts in with a gobra.json job file.
set -euo pipefail
self="$(cd -- "$(dirname -- "$0")" && pwd)/$(basename -- "$0")"
cd "$(dirname "$self")/../go"

# Every package with a gobra.json carries deliberate-violation controls in a
# file of the same name, which check_negative sources.
controls="$(dirname "$self")/gobra-controls"
units_tool="$(dirname "$self")/gobra-units.py"
negative_packages=()
for file in "$controls"/*/*.sh; do
  file=${file#"$controls"/}
  negative_packages+=("${file%.sh}")
done

image="ghcr.io/viperproject/gobra:v26.09@sha256:5e96431b06c2e6209aa767df9153bb4cf8b2620598598f1d7d3f3a74c09c14f9"

# A diverging proof would otherwise run until the CI job is cancelled, which
# discards the log that names it. A control for one function needs seconds.
proof_timeout="${NAS_GOBRA_TIMEOUT:-900}"
control_timeout=300
run_timeout=$proof_timeout
if [[ ! "$proof_timeout" =~ ^[1-9][0-9]*$ ]]; then
  printf 'gobra-check: NAS_GOBRA_TIMEOUT must be a positive number of seconds\n' >&2
  exit 2
fi
((control_timeout < proof_timeout)) || control_timeout=$proof_timeout

# One verifier run checks all mutated functions of a package together. A control
# that it does not settle verifies its function alone, and the whole package when
# that is inconclusive. "package" always verifies the whole package.
mutation_scope="${NAS_GOBRA_MUTATION_SCOPE:-member}"
if [[ "$mutation_scope" != member && "$mutation_scope" != package ]]; then
  printf 'gobra-check: NAS_GOBRA_MUTATION_SCOPE must be member or package\n' >&2
  exit 2
fi

# A proof is reusable while everything that the verifier reads is unchanged: the
# package, the contracts of what it imports, the stubs that it uses, the job
# configuration, the mutations of a negative unit and the verifier build.
unit_key() {
  local native verifier=$image
  if [[ "${NAS_GOBRA_RUNTIME:-auto}" != docker ]] && native=$(command -v gobra); then
    native=$(sha256sum -- "$native") || return
    verifier=${native%% *}
  fi
  python3 -I "$units_tool" key "$1" "$2" "$controls" "$verifier"
}

# --shard I/N runs the units packed into shard I of N: one unit per opted-in
# package and one per package with negative controls. Every shard computes the
# same packing. --list-shard only prints a shard's units.
#
# scripts/gobra-weights holds the CI seconds of each unit. It only balances the
# shards, so it is no input of unit_key; a unit without a weight counts as a
# minute.
#
# --collect DIRECTORY gathers the reports of all shards below DIRECTORY into
# NAS_GOBRA_CACHE_DIR. It fails when a unit has no proof of the present inputs.
#
# NAS_GOBRA_REPORT is the absolute path of a file that gets one line per unit:
# kind, package, proved, cached or failed, the seconds of the proof, unit_key,
# and when and in which CI run it was proved.
if [[ "${1:-}" == --collect ]]; then
  if (($# != 2)) || [[ ! -d "$2" || -z "${NAS_GOBRA_CACHE_DIR:-}" ]]; then
    printf 'usage: NAS_GOBRA_CACHE_DIR=DIRECTORY gobra-check.sh --collect REPORTS\n' >&2
    exit 2
  fi
  mkdir -p -- "$NAS_GOBRA_CACHE_DIR"
  declare -A proved=()
  while IFS=$'\t' read -r kind package result seconds key origin; do
    [[ "$result" == proved || "$result" == cached ]] || continue
    [[ "$key" =~ ^[0-9a-f]{64}$ ]] || continue
    proved["$kind $package $key"]=1
    printf '%s %s\n' "$seconds" "$origin" >"$NAS_GOBRA_CACHE_DIR/$key"
  done < <(find "$2" -type f -name '*.tsv' -exec cat {} +)
  units=$("$self" --list-shard 0/1)
  missing=0
  while read -r kind package; do
    key=$(unit_key "$kind" "$package")
    if [[ ! -v proved["$kind $package $key"] ]]; then
      printf 'gobra-check: no shard proved %s %s (%s)\n' "$kind" "$package" "$key" >&2
      missing=1
    fi
  done <<<"$units"
  find "$NAS_GOBRA_CACHE_DIR" -type f -mtime +30 -delete
  exit "$missing"
fi

if [[ "${1:-}" == --shard || "${1:-}" == --list-shard ]]; then
  if (($# != 2)) || [[ ! "$2" =~ ^([0-9]+)/([1-9][0-9]*)$ ]] || ((BASH_REMATCH[1] >= BASH_REMATCH[2])); then
    printf 'usage: gobra-check.sh %s INDEX/COUNT\n' "$1" >&2
    exit 2
  fi
  index=${BASH_REMATCH[1]} count=${BASH_REMATCH[2]}
  declare -A unit_seconds=()
  while read -r kind package seconds; do
    unit_seconds["$kind $package"]=$seconds
  done <"$(dirname "$self")/gobra-weights"
  units=()
  for package in "${negative_packages[@]}"; do
    if [[ ! -f "$package/gobra.json" ]]; then
      printf 'gobra-check: scripts/gobra-controls has controls for %s, which has no gobra.json\n' "$package" >&2
      exit 2
    fi
    units+=("negative $package")
  done
  if ! discovered=$(find . -path ./verification -prune -o -name gobra.json -printf '%h\n' | sed 's|^\./||' | sort); then
    printf 'gobra-check: could not discover proof jobs\n' >&2
    exit 2
  fi
  declare -A baseline_jobs=()
  while IFS= read -r package; do
    [[ -n "$package" ]] || continue
    baseline_jobs["$package"]=1
    units+=("baseline $package")
  done <<<"$discovered"
  for package in "${negative_packages[@]}"; do
    if [[ ! -v baseline_jobs["$package"] ]]; then
      printf 'gobra-check: proof discovery omitted %s\n' "$package" >&2
      exit 2
    fi
  done
  declare -a load=()
  for ((shard = 0; shard < count; shard++)); do
    load[shard]=0
  done
  assigned=()
  declare -A remaining=()
  for unit in "${units[@]}"; do
    remaining["$unit"]=1
  done
  if ! ordered=$(for unit in "${units[@]}"; do
    printf '%d\t%s\n' "${unit_seconds[$unit]:-60}" "$unit"
  done | sort -t $'\t' -k1,1nr -k2,2); then
    printf 'gobra-check: could not order proof units\n' >&2
    exit 2
  fi
  while IFS=$'\t' read -r seconds unit; do
    if [[ ! "$seconds" =~ ^[1-9][0-9]*$ || -z "$unit" || ! -v remaining["$unit"] ]]; then
      printf 'gobra-check: invalid or duplicate proof unit in shard plan\n' >&2
      exit 2
    fi
    unset 'remaining[$unit]'
    lightest=0
    for ((shard = 1; shard < count; shard++)); do
      ((load[shard] < load[lightest])) && lightest=$shard
    done
    load[lightest]=$((load[lightest] + seconds))
    ((lightest == index)) && assigned+=("$unit")
  done <<<"$ordered"
  if ((${#remaining[@]} != 0)); then
    printf 'gobra-check: shard plan omitted proof units\n' >&2
    exit 2
  fi
  units=("${assigned[@]}")
  if [[ "$1" == --list-shard ]]; then
    ((${#units[@]} == 0)) || printf '%s\n' "${units[@]}"
    exit
  fi
  cache_dir="${NAS_GOBRA_CACHE_DIR:-}"
  if [[ -n "$cache_dir" ]]; then
    mkdir -p -- "$cache_dir"
  fi
  report="${NAS_GOBRA_REPORT:-/dev/null}"
  : >"$report"
  shard_failed=0
  for unit in "${units[@]}"; do
    read -r kind package <<<"$unit"
    key=$(unit_key "$kind" "$package")
    # A marker may come from member scope, which cannot stand in for a
    # requested whole-package control run.
    if [[ -n "$cache_dir" && -s "$cache_dir/$key" && ("$kind" == baseline || "$mutation_scope" == member) ]]; then
      touch -- "$cache_dir/$key"
      read -r seconds origin <"$cache_dir/$key"
      printf 'gobra-check: %s cached: proved %s in %ss from identical inputs (%s)\n' "$unit" "$origin" "$seconds" "$key"
      printf '%s\t%s\tcached\t%s\t%s\t%s\n' "$kind" "$package" "$seconds" "$key" "$origin" >>"$report"
      continue
    fi
    started=$SECONDS
    arguments=("$package")
    if [[ "$kind" == negative ]]; then
      arguments=(--check-negative --skip-baseline "$package")
    fi
    rc=0 result=proved
    "$self" "${arguments[@]}" || rc=$?
    seconds=$((SECONDS - started))
    origin="$(date -u +%Y-%m-%dT%H:%MZ) run ${GITHUB_RUN_ID:-local}"
    if ((rc != 0)); then
      shard_failed=1 result=failed
    elif [[ -n "$cache_dir" ]]; then
      printf '%s %s\n' "$seconds" "$origin" >"$cache_dir/$key"
    fi
    printf 'gobra-check: %s %s: status %d after %ds (%s)\n' "$unit" "$result" "$rc" "$seconds" "$key"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$kind" "$package" "$result" "$seconds" "$key" "$origin" >>"$report"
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

check_negative=0
skip_baseline=0
while (($#)); do
  case "$1" in
    --check-negative)
      check_negative=1
      shift
      ;;
    --skip-baseline)
      skip_baseline=1
      shift
      ;;
    *)
      break
      ;;
  esac
done

if ((skip_baseline && !check_negative)); then
  printf 'gobra-check: --skip-baseline requires --check-negative\n' >&2
  exit 2
fi

if ((check_negative)); then
  if (($# > 1)); then
    printf 'gobra-check: --check-negative takes at most one job\n' >&2
    exit 2
  fi
  negative_job="${1:-internal/nativerule}"
  if [[ " ${negative_packages[*]} " != *" $negative_job "* ]]; then
    printf 'gobra-check: no negative controls for %s\n' "$negative_job" >&2
    exit 2
  fi
  set -- "$negative_job"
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

if [[ "$runtime" != native ]] && ! "$runtime" image inspect "$image" >/dev/null 2>&1; then
  for attempt in 1 2 3; do
    "$runtime" pull --quiet "$image" >/dev/null && break
    ((attempt < 3)) || { printf 'gobra-check: could not fetch %s\n' "$image" >&2; exit 1; }
    sleep 10
  done
fi

# verifier_command ROOT ARGUMENT... sets command to a run of the verifier.
# "@SRC@" in an argument becomes the path at which the verifier sees ROOT.
verifier_command() {
  local root=$1
  shift
  command=(timeout --kill-after=30 "$run_timeout")
  if [[ "$runtime" == native ]]; then
    command+=(env JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-Xss128m" gobra "${@//@SRC@/$root}")
  else
    command+=("$runtime" run --rm --init --network=none -w /src -v "$root:/src:ro"
      --entrypoint java "$image" -Xss128m -jar /gobra/gobra.jar "${@//@SRC@//src}")
  fi
}

# The verifier sometimes hangs right after its start. One more run tells that
# apart from a proof that diverges.
run_gobra() (
  root=$1 label=$2
  shift 2
  cd -- "$root" || exit
  verifier_command "$PWD" "$@"
  for attempt in 1 2; do
    rc=0
    "${command[@]}" || rc=$?
    ((rc == 124 || rc == 137)) || break
    printf 'gobra-check: %s did not finish within %ss (attempt %d of 2)\n' "$label" "$run_timeout" "$attempt"
  done
  exit "$rc"
)

verify_job() {
  run_gobra "$1" "$2" --config "@SRC@/$2"
}

fixture_root=""
run_log_dir=""
# shellcheck disable=SC2317,SC2329
cleanup() {
  if [[ -n "$fixture_root" ]]; then
    rm -rf -- "$fixture_root"
  fi
  if [[ -n "$run_log_dir" ]]; then
    rm -rf -- "$run_log_dir"
  fi
}
trap cleanup EXIT

source_root="$PWD"
if ((check_negative)); then
  fixture_root=$(mktemp -d)
  source_root="$fixture_root/source"
  cp -R "$negative_job" "$fixture_root/baseline"
  mkdir -p "$source_root"
  cp -R cmd internal gobra-mod.json verification "$source_root/"
fi

failed=0
if ((!skip_baseline)); then
  if ((jobs == 1 || ${#packages[@]} <= 1)); then
    for package in "${packages[@]}"; do
      printf '== gobra: %s\n' "$package"
      verify_job "$source_root" "$package" || failed=1
    done
  else
    run_log_dir=$(mktemp -d)
    declare -a pids=()
    declare -a logs=()
    running=0
    for idx in "${!packages[@]}"; do
      package="${packages[$idx]}"
      log="$run_log_dir/$idx.log"
      logs+=("$log")
      verify_job "$source_root" "$package" >"$log" 2>&1 &
      pids+=("$!")
      running=$((running + 1))
      if ((running >= jobs)); then
        wait -n || true
        running=$((running - 1))
      fi
    done
    for idx in "${!packages[@]}"; do
      package="${packages[$idx]}"
      rc=0
      wait "${pids[$idx]}" || rc=$?
      printf '== gobra: %s\n' "$package"
      cat "${logs[$idx]}"
      if ((rc != 0)); then
        failed=1
      fi
    done
  fi
fi

matches_negative_diagnostic() {
  local source=$1 kind=$2 assertion=$3 log=$4
  GOBRA_DIAGNOSTIC="(/${source}\\.go:[0-9]+:[0-9]+> $kind)" GOBRA_ASSERTION="$assertion" awk '
    /Error at: </ { targeted = $0 ~ ENVIRON["GOBRA_DIAGNOSTIC"] }
    /Gobra found/ { targeted = 0 }
    targeted && index($0, ENVIRON["GOBRA_ASSERTION"]) { matched = 1 }
    /Gobra found [0-9]+ errors?\./ { summaries++ }
    /Gobra found 1 errors?\./ { expected_count = 1 }
    END { exit !(matched && expected_count && summaries == 1) }
  ' "$log"
}

if ((check_negative && !failed)); then
  declare -A checked_sources=() settled=()
  mutation=0
  if [[ "$mutation_scope" == member ]]; then
    batch_root="$fixture_root/batch"
    cp -R "$source_root" "$batch_root"
    if selected=$(python3 -I "$units_tool" batch "$batch_root" "$negative_job" "$controls" "$fixture_root/plan") &&
      [[ -n "$selected" ]]; then
      mapfile -t arguments <<<"$selected"
      verifier_command "$batch_root" "${arguments[@]}"
      printf '== gobra: deliberate violations in %s\n' "$negative_job"
      python3 -I "$units_tool" judge "$fixture_root/plan" "$fixture_root/settled" -- "${command[@]}"
      while read -r index; do
        settled[$index]=1
      done <"$fixture_root/settled"
    fi
  fi
  check_mutation() {
    local source="$1" edit="$2" assertion="$3" kind="${4:-Postcondition might not hold}"
    checked_sources["$source"]=1
    mutation=$((mutation + 1))
    [[ ! -v settled[$((mutation - 1))] ]] || return 0
    local log="$fixture_root/$1.log" rc=0 selected=""
    local original="$fixture_root/baseline/$source.go" candidate="$source_root/$negative_job/$source.go"
    sed "$edit" "$original" >"$candidate"
    printf '== gobra: deliberate violation in %s.go\n' "$source"
    if cmp -s "$original" "$candidate"; then
      printf 'gobra-check: mutation matched no code in %s.go\n' "$source" >&2
      failed=1
      return
    fi
    local conclusive=0
    if [[ "$mutation_scope" == member ]]; then
      if selected=$(python3 -I "$units_tool" member "$source_root" "$negative_job" "$original" "$source" 2>&1); then
        mapfile -t arguments <<<"$selected"
        run_timeout=$control_timeout run_gobra "$source_root" "$negative_job" "${arguments[@]}" >"$log" 2>&1 || rc=$?
        selected='the member result was inconclusive'
        # A verifier that did not complete stays a failure.
        if ((rc > 1)) || { ((rc == 1)) && matches_negative_diagnostic "$source" "$kind" "$assertion" "$log"; }; then
          conclusive=1
        fi
      fi
      ((conclusive)) || printf 'gobra-check: verifying the whole package for %s.go: %s\n' "$source" "$selected"
    fi
    if ((!conclusive)); then
      rc=0
      verify_job "$source_root" "$negative_job" >"$log" 2>&1 || rc=$?
    fi
    cat "$log"
    if ((rc == 0)); then
      printf 'gobra-check: verifier unexpectedly accepted the mutation in %s.go\n' "$source" >&2
      failed=1
    elif ((rc != 1)); then
      printf 'gobra-check: verifier did not complete the mutation in %s.go (status %d)\n' "$source" "$rc" >&2
      failed=1
    elif ! matches_negative_diagnostic "$source" "$kind" "$assertion" "$log"; then
      printf 'gobra-check: expected only the targeted error in %s.go\n' "$source" >&2
      failed=1
    fi
    cp "$original" "$candidate"
  }

  # Every verified file with a postcondition needs at least one mutation. This
  # finds forgotten files; it does not show that each postcondition is covered.
  finish_negative() {
    local file source
    local header_only=0
    grep -Eq '"only_files_with_header"[[:space:]]*:[[:space:]]*true' "$fixture_root/baseline/gobra.json" && header_only=1
    for file in "$fixture_root/baseline/"*.go; do
      source=${file##*/}
      [[ "$source" != *_test.go ]] || continue
      if ((header_only)) && ! grep -q '^// +gobra$' "$file"; then continue; fi
      if grep -Eq '^[[:space:]]*// @ ensures' "$file" && [[ ! -v "checked_sources[${source%.go}]" ]]; then
        printf 'gobra-check: no negative control for %s\n' "$source" >&2
        failed=1
      fi
    done
    exit "$failed"
  }

  # shellcheck source=scripts/gobra-controls/internal/hardening.sh
  source "$controls/$negative_job.sh"
  printf 'gobra-check: %d of %d controls of %s settled together\n' "${#settled[@]}" "$mutation" "$negative_job"
  finish_negative
fi
exit "$failed"
