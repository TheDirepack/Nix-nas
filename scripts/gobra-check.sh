#!/usr/bin/env bash
# Gobra verification of every Go package that opts in with a gobra.json job file.
set -euo pipefail
self="$(cd -- "$(dirname -- "$0")" && pwd)/$(basename -- "$0")"
cd "$(dirname "$self")/../go"

# Every package with a gobra.json carries deliberate-violation controls in a
# file of the same name, which check_negative sources.
controls="$(dirname "$self")/gobra-controls"
negative_packages=()
for file in "$controls"/*/*.sh; do
  file=${file#"$controls"/}
  negative_packages+=("${file%.sh}")
done

image="ghcr.io/viperproject/gobra:v26.09@sha256:5e96431b06c2e6209aa767df9153bb4cf8b2620598598f1d7d3f3a74c09c14f9"

# A diverging proof would otherwise run until the CI job is cancelled, which
# discards the log that names it.
proof_timeout="${NAS_GOBRA_TIMEOUT:-1500}"
if [[ ! "$proof_timeout" =~ ^[1-9][0-9]*$ ]]; then
  printf 'gobra-check: NAS_GOBRA_TIMEOUT must be a positive number of seconds\n' >&2
  exit 2
fi

# A negative control verifies only the mutated member and falls back to its whole
# package when that is inconclusive. "package" always verifies the whole package.
mutation_scope="${NAS_GOBRA_MUTATION_SCOPE:-member}"
if [[ "$mutation_scope" != member && "$mutation_scope" != package ]]; then
  printf 'gobra-check: NAS_GOBRA_MUTATION_SCOPE must be member or package\n' >&2
  exit 2
fi

module_path=github.com/TheDirepack/Nix-nas/go

# The verifier reads only a package, the in-module packages it imports, the
# trusted stubs and the job configuration, so a result is reusable exactly
# when all of those, this script, the mutations of a negative unit and the
# verifier build are unchanged.
unit_key() (
  set -o pipefail
  local kind=$1 package=$2 dir import native imports
  local -A seen=()
  local -a queue=("$package")
  while ((${#queue[@]})); do
    dir=${queue[0]}
    queue=("${queue[@]:1}")
    [[ -z "${seen[$dir]:-}" ]] || continue
    seen[$dir]=1
    if ! imports=$(find "$dir" -maxdepth 1 -type f \( -name '*.go' ! -name '*_test.go' -o -name '*.gobra' \) \
      -exec bash -c '
        pattern=$1
        shift
        grep -ohE "$pattern" "$@" || [[ $? == 1 ]]
      ' bash "$module_path/[[:alnum:]_./-]+" {} + | sed "s|^$module_path/||" | sort -u); then
      printf 'gobra-check: could not discover proof dependencies in %s\n' "$dir" >&2
      return 1
    fi
    while IFS= read -r import; do
      [[ -n "$import" ]] || continue
      [[ -d "$import" && -z "${seen[$import]:-}" ]] && queue+=("$import")
    done <<<"$imports"
  done
  {
    printf 'unit %s %s\nverifier %s %s\n' "$kind" "$package" "${NAS_GOBRA_RUNTIME:-auto}" "$image"
    if [[ "${NAS_GOBRA_RUNTIME:-auto}" != docker ]] && native=$(command -v gobra); then
      sha256sum -- "$native" || return
    fi
    for dir in "${!seen[@]}"; do
      find "$dir" -maxdepth 1 -type f \( -name '*.go' ! -name '*_test.go' -o -name '*.gobra' -o -name gobra.json \) -print0 || return
    done | sort -z | xargs -0 -r sha256sum || return
    find verification -type f -print0 | sort -z | xargs -0 -r sha256sum || return
    [[ "$kind" == baseline ]] || sha256sum "$controls/$package.sh" || return
    sha256sum gobra-mod.json "$self"
  } | sha256sum | cut -c1-64
)

# Measured CI seconds per unit (run 51089553991). Shards are packed longest
# first from these, so a stale figure can only unbalance shards, never drop a
# unit; an unlisted unit counts as a minute.
declare -A unit_seconds=(
  ["baseline cmd/nas-cockpit-api"]=73
  ["baseline cmd/nas-secrets"]=182
  ["baseline cmd/nas-setup-storage"]=78
  ["baseline cmd/nas-unlock-api"]=44
  ["baseline cmd/nas-v2"]=24
  ["baseline cmd/nas-zfs"]=96
  ["baseline internal/backuprule"]=9
  ["baseline internal/firewallrule"]=17
  ["baseline internal/firstrunrule"]=58
  ["baseline internal/firststartrule"]=64
  ["baseline internal/healthrule"]=9
  ["baseline internal/routerule"]=12
  ["baseline internal/cmdexec"]=390
  ["baseline internal/cockpitapi"]=12
  ["baseline internal/config"]=52
  ["baseline internal/hardening"]=8
  ["baseline internal/hostfs"]=20
  ["baseline internal/identityplan"]=32
  ["baseline internal/identityrule"]=24
  ["baseline internal/keepass"]=202
  ["baseline internal/lineio"]=24
  ["baseline internal/nassecrets"]=209
  ["baseline internal/opjournalrule"]=8
  ["baseline internal/oplockrule"]=39
  ["baseline internal/osupdaterule"]=13
  ["baseline internal/restorerule"]=19
  ["baseline internal/secret"]=123
  ["baseline internal/setupkp"]=31
  ["baseline internal/setuprule"]=141
  ["baseline internal/stateio"]=29
  ["baseline internal/staterule"]=16
  ["baseline internal/syspath"]=14
  ["baseline internal/txn"]=59
  ["baseline internal/unlockapi"]=73
  ["baseline internal/v2apply"]=39
  ["baseline internal/v2policy"]=23
  ["baseline internal/v2service"]=19
  ["baseline internal/v2request"]=12
  ["negative cmd/nas-cockpit-api"]=355
  ["negative cmd/nas-setup-storage"]=168
  ["negative cmd/nas-secrets"]=182
  ["negative cmd/nas-unlock-api"]=52
  ["negative cmd/nas-v2"]=93
  ["negative cmd/nas-zfs"]=300
  ["negative internal/backuprule"]=110
  ["negative internal/firewallrule"]=211
  ["negative internal/firstrunrule"]=369
  ["negative internal/firststartrule"]=266
  ["negative internal/healthrule"]=45
  ["negative internal/routerule"]=222
  ["negative internal/cmdexec"]=120
  ["negative internal/cockpitapi"]=45
  ["negative internal/config"]=121
  ["negative internal/hardening"]=12
  ["negative internal/hostfs"]=90
  ["negative internal/identityplan"]=643
  ["negative internal/identityrule"]=318
  ["negative internal/keepass"]=152
  ["negative internal/lineio"]=64
  ["negative internal/nassecrets"]=479
  ["negative internal/opjournalrule"]=41
  ["negative internal/oplockrule"]=295
  ["negative internal/osupdaterule"]=70
  ["negative internal/restorerule"]=342
  ["negative internal/secret"]=918
  ["negative internal/setupkp"]=82
  ["negative internal/setuprule"]=511
  ["negative internal/stateio"]=114
  ["negative internal/staterule"]=93
  ["negative internal/syspath"]=217
  ["negative internal/txn"]=278
  ["negative internal/unlockapi"]=301
  ["negative internal/v2apply"]=327
  ["negative internal/v2policy"]=298
  ["negative internal/v2service"]=995
  ["negative internal/inputrule"]=313
  ["negative internal/v2request"]=163
)

# --shard I/N runs the units packed into shard I of N: one unit per opted-in
# package and one per package with negative controls. Every shard computes the
# same packing. --list-shard only prints a shard's units.
if [[ "${1:-}" == --shard || "${1:-}" == --list-shard ]]; then
  if (($# != 2)) || [[ ! "$2" =~ ^([0-9]+)/([1-9][0-9]*)$ ]] || ((BASH_REMATCH[1] >= BASH_REMATCH[2])); then
    printf 'usage: gobra-check.sh %s INDEX/COUNT\n' "$1" >&2
    exit 2
  fi
  index=${BASH_REMATCH[1]} count=${BASH_REMATCH[2]}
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
  cache_dir="${NAS_GOBRA_CACHE_DIR:-}"
  if [[ -n "$cache_dir" ]]; then
    mkdir -p -- "$cache_dir"
  fi
  shard_failed=0
  for ((unit = 0; unit < ${#units[@]}; unit++)); do
    read -r kind package <<<"${units[unit]}"
    if [[ "$1" == --list-shard ]]; then
      printf '%s %s\n' "$kind" "$package"
      continue
    fi
    key=""
    if [[ -n "$cache_dir" ]]; then
      key=$(unit_key "$kind" "$package")
      # A marker may come from member scope, which cannot stand in for a
      # requested whole-package control run.
      if [[ -e "$cache_dir/$key" && ("$kind" == baseline || "$mutation_scope" == member) ]]; then
        touch -- "$cache_dir/$key"
        printf 'gobra-check: %s %s verified earlier with identical inputs (%s)\n' "$kind" "$package" "$key"
        continue
      fi
    fi
    started=$SECONDS
    arguments=("$package")
    if [[ "$kind" == negative ]]; then
      arguments=(--check-negative --skip-baseline "$package")
    fi
    rc=0
    "$self" "${arguments[@]}" || rc=$?
    printf 'gobra-check: %s %s exited %d after %ds\n' "$kind" "$package" "$rc" "$((SECONDS - started))"
    if ((rc != 0)); then
      shard_failed=1
    elif [[ -n "$key" ]]; then
      : >"$cache_dir/$key"
    fi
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
  negative_job="${1:-internal/v2request}"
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

# run_gobra ROOT LABEL ARGUMENT... replaces "@SRC@" in each argument with the
# path at which the verifier sees ROOT.
run_gobra() (
  root=$1 label=$2
  shift 2
  cd -- "$root" || exit
  rc=0
  if [[ "$runtime" == native ]]; then
    JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-Xss128m" \
      timeout --kill-after=30 "$proof_timeout" gobra "${@//@SRC@/$PWD}" || rc=$?
  else
    timeout --kill-after=30 "$proof_timeout" \
      "$runtime" run --rm --init --network=none -w /src -v "$PWD:/src:ro" \
      --entrypoint java "$image" -Xss128m -jar /gobra/gobra.jar \
      "${@//@SRC@//src}" || rc=$?
  fi
  if ((rc == 124 || rc == 137)); then
    printf 'gobra-check: %s did not finish within %ss\n' "$label" "$proof_timeout"
  fi
  exit "$rc"
)

verify_job() {
  run_gobra "$1" "$2" --config "@SRC@/$2"
}

# member_arguments ROOT PACKAGE ORIGINAL SOURCE prints the arguments, one per
# line, that verify only the function of SOURCE.go that differs from ORIGINAL,
# under the settings of the package's job. Job files cannot select members:
# their input_files key conflicts with the module's project_root. It fails when
# the change is not confined to one top-level Go function and its contract, or
# when a setting has no known command-line form.
member_arguments() {
  python3 -I - "$@" <<'PY'
import difflib
import json
import pathlib
import re
import sys

root, package, original, source = pathlib.Path(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3]), sys.argv[4]
directory = root / package
config = json.loads((root / "gobra-mod.json").read_text(encoding="utf-8"))["default_job_cfg"]
job = json.loads((directory / "gobra.json").read_text(encoding="utf-8"))
if "includes" in job:
    sys.exit("job includes are relative to the job")
config.update(job)

before = original.read_text(encoding="utf-8").splitlines()
after = (directory / f"{source}.go").read_text(encoding="utf-8").splitlines()
members = []
for start, line in enumerate(after):
    if not line.startswith("func "):
        continue
    end = start
    if not line.endswith("}"):
        while end < len(after) and after[end] != "}":
            end += 1
    first = start
    while first > 0 and after[first - 1].startswith("//"):
        first -= 1
    members.append((first, start, end))
touched = set()
for tag, _, _, low, high in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
    if tag == "equal":
        continue
    # A deletion leaves no line behind, so its neighbours locate it.
    lines = range(low, high) if high > low else (low - 1, low)
    for changed in lines:
        touched.add(next((start for first, start, end in members if first <= changed <= end), None))
if len(touched) != 1 or None in touched:
    sys.exit("the change is not confined to one function")
line = touched.pop() + 1

header_only = config.pop("only_files_with_header", False)
arguments = ["--input"]
for path in sorted([*directory.glob("*.go"), *directory.glob("*.gobra")]):
    if path.name.endswith("_test.go"):
        continue
    if header_only and not re.search(r"(?m)^// \+gobra$", path.read_text(encoding="utf-8")):
        continue
    position = f"@{line}" if path.name == f"{source}.go" else ""
    arguments.append(f"@SRC@/{package}/{path.name}{position}")
arguments += ["--module", config.pop("module"), "--include"]
arguments += [f"@SRC@/{include}".removesuffix("/.") for include in config.pop("includes")]
arguments += ["--assertTimeout", str(config.pop("assert_timeout"))]
if header_only:
    arguments.append("--onlyFilesWithHeader")
if config.pop("check_consistency"):
    arguments.append("--checkConsistency")
arguments += config.pop("other", [])
config.pop("project_root")
if config:
    sys.exit(f"no command-line form for {sorted(config)}")
print("\n".join(arguments))
PY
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
  declare -A checked_sources=()
  check_mutation() {
    local source="$1" edit="$2" assertion="$3" kind="${4:-Postcondition might not hold}"
    local log="$fixture_root/$1.log" rc=0 selected=""
    local original="$fixture_root/baseline/$source.go" candidate="$source_root/$negative_job/$source.go"
    sed "$edit" "$original" >"$candidate"
    printf '== gobra: deliberate violation in %s.go\n' "$source"
    if cmp -s "$original" "$candidate"; then
      printf 'gobra-check: mutation matched no code in %s.go\n' "$source" >&2
      failed=1
      return
    fi
    local settled=0
    if [[ "$mutation_scope" == member ]]; then
      if selected=$(member_arguments "$source_root" "$negative_job" "$original" "$source" 2>&1); then
        local -a arguments
        mapfile -t arguments <<<"$selected"
        run_gobra "$source_root" "$negative_job" "${arguments[@]}" >"$log" 2>&1 || rc=$?
        selected='the member result was inconclusive'
        # A verifier that did not complete stays a failure.
        if ((rc > 1)) || { ((rc == 1)) && matches_negative_diagnostic "$source" "$kind" "$assertion" "$log"; }; then
          settled=1
        fi
      fi
      ((settled)) || printf 'gobra-check: verifying the whole package for %s.go: %s\n' "$source" "$selected"
    fi
    if ((!settled)); then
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
    checked_sources["$source"]=1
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
  finish_negative
fi
exit "$failed"
