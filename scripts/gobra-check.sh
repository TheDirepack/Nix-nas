#!/usr/bin/env bash
# Gobra verification of every Go package that opts in with a gobra.json job file.
set -euo pipefail
self="$(cd -- "$(dirname -- "$0")" && pwd)/$(basename -- "$0")"
cd "$(dirname "$self")/../go"

# Every package with a gobra.json carries deliberate-violation controls below.
negative_packages=(
  cmd/nas-cockpit-api
  cmd/nas-keepass-setup
  cmd/nas-secrets
  cmd/nas-setup-storage
  cmd/nas-unlock-api
  cmd/nas-v2
  cmd/nas-zfs
  internal/backuprule
  internal/cmdexec
  internal/cockpitapi
  internal/config
  internal/firewallrule
  internal/firstrunrule
  internal/firststartrule
  internal/hardening
  internal/hostfs
  internal/identityplan
  internal/identityrule
  internal/inputrule
  internal/keepass
  internal/lineio
  internal/nassecrets
  internal/opjournalrule
  internal/oplockrule
  internal/restorerule
  internal/routerule
  internal/secret
  internal/setupkp
  internal/setuprule
  internal/stateio
  internal/staterule
  internal/syspath
  internal/txn
  internal/unlockapi
  internal/v2apply
  internal/v2policy
  internal/v2request
  internal/v2service
)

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
# when all of those, this script (which holds the mutations) and the verifier
# build are unchanged.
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
    sha256sum gobra-mod.json go.mod go.sum "$self"
  } | sha256sum | cut -c1-64
)

# Measured CI seconds per unit (run 51089553991). Shards are packed longest
# first from these, so a stale figure can only unbalance shards, never drop a
# unit; an unlisted unit counts as a minute.
declare -A unit_seconds=(
  ["baseline cmd/nas-cockpit-api"]=73
  ["baseline cmd/nas-keepass-setup"]=50
  ["baseline cmd/nas-secrets"]=182
  ["baseline cmd/nas-setup-storage"]=78
  ["baseline cmd/nas-unlock-api"]=44
  ["baseline cmd/nas-v2"]=24
  ["baseline cmd/nas-zfs"]=96
  ["baseline internal/backuprule"]=8
  ["baseline internal/firewallrule"]=17
  ["baseline internal/firstrunrule"]=58
  ["baseline internal/firststartrule"]=64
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
  ["negative cmd/nas-keepass-setup"]=182
  ["negative cmd/nas-secrets"]=182
  ["negative cmd/nas-unlock-api"]=52
  ["negative cmd/nas-v2"]=93
  ["negative cmd/nas-zfs"]=300
  ["negative internal/backuprule"]=49
  ["negative internal/firewallrule"]=211
  ["negative internal/firstrunrule"]=369
  ["negative internal/firststartrule"]=266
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
  ["negative internal/v2service"]=439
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
      printf 'gobra-check: negative_packages lists %s, which has no gobra.json\n' "$package" >&2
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
  cp -R cmd internal gobra-mod.json go.mod go.sum verification "$source_root/"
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

  # A postcondition without a control could be weakened unnoticed, so every
  # verified file that states one needs a mutation targeting it.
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

  if [[ "$negative_job" == internal/hardening ]]; then
    check_mutation process 's/unix.Rlimit{}/unix.Rlimit{Cur: 1}/' 'CoreLimitZero' 'Fold might fail'
    check_mutation process 's/PR_SET_DUMPABLE, 0/PR_SET_DUMPABLE, 1/' 'ProcessNotDumpable' 'Fold might fail'
    finish_negative
  fi

  if [[ "$negative_job" == internal/lineio ]]; then
    check_mutation lineio 's/return ErrExtraInput/return nil/' '(res == nil) == errors.Is(err, eof)'
    check_mutation lineio 's/len(out) == 0 ||/len(out) < 0 ||/' 'err == nil ==> 1 <= len(res) && len(res) <= MaxPlainLine'
    check_mutation lineio 's/ || !utf8.ValidString(line) {/ {/' 'utf8.ValidString(res)'
    check_mutation lineio 's/^\t\ts.one\[0\] = 0$//' 's.one[0] == 0' 'Fold might fail'
    finish_negative
  fi

  if [[ "$negative_job" == internal/syspath ]]; then
    check_mutation syspath "s/if len(s) == 0 || s\[0\] != '\/' {/if len(s) == 0 {/" 'res.IsClean()'
    check_mutation syspath 's/if len(s) > 1 \&\& !cleanComponents(s) {/if false {/' 'res.IsClean()'
    check_mutation syspath '/^func isControl/ s/ || c == 0x7f }/ }/' 'res == ControlSpec(c)'
    check_mutation syspath "s/return s\[i+1\] != '\.' || .*/return true/" 'res == ComponentSpec(s, i)'
    check_mutation syspath "s/if s\[i\] == '\/' || isControl(s\[i\]) {/if isControl(s[i]) {/" "s[j] != '/'" 'Loop invariant might not be preserved'
    check_mutation syspath "s/ || s\[0\] == '-' || s\[0\] == '\.' {/ || s[0] == '.' {/" 'res == UnitSpec(s)'
    check_mutation syspath 's/if !validUnitName(s) || !hasUnitSuffix(s) {/if !validUnitName(s) {/' '(err == nil) == (UnitSpec(s)'
    check_mutation syspath '/^func hasUnitSuffix/,/^}/ s/ || strings.HasSuffix(s, ".mount")//' 'res == (strings.HasSuffix(s, ".service")'
    check_mutation syspath 's/ || !isLower(s\[0\]) {/ {/' 'res == AccountSpec(s)'
    check_mutation syspath 's/ || !strings\.HasSuffix(s, "\.target")//' 'strings.HasSuffix(s, ".target")'
    check_mutation syspath 's/ || descends(b\.p, a\.p)//' 'AncestorSpec(b.p, a.p)'
    check_mutation syspath 's/ || descends(a\.p, b\.p) || descends(b\.p, a\.p)//' 'AncestorSpec(b.p, a.p)'
    check_mutation syspath 's/dir = a\.p + "\/"/dir = "\/"/' 'res.String() == a.String() + "/" + n.String()'
    check_mutation syspath 's/^\tif n > 0 {/\tif false {/' 'ParentSpec(a.String(), res.String())'
    check_mutation syspath 's/^\tres = a\.p\[n+1:\]/\tres = a.p[n:]/' 'reveal NameSpec(res)' 'Assert might fail'
    check_mutation syspath '/^func (a Abs) Base/,/^}/ { s/^\tres = a\.p\[n+1:\]/\tres = a.p[n:]/; /assert !a.IsRoot() ==> reveal NameSpec(res)/d; }' 'FinalSpec(a.String(), res)'
    check_mutation syspath 's/if !StartsComponent(s, 0) || !printable(s) /if !printable(s) /' 'res.String() == s && res.IsValid()'
    finish_negative
  fi

  if [[ "$negative_job" == internal/hostfs ]]; then
    check_mutation hostfs 's/child, err := unix\.Openat(fd, part, directoryFlags, 0)/child, err := unix.Openat(fd, part, unix.O_PATH, 0)/' 'unix.OpenFlags(fd) == requiredDirectoryFlags' 'Loop invariant might not be preserved'
    check_mutation hostfs '/^func openParent/,/^func / s/p\.IsZero() || p\.IsRoot()/p.IsZero()/' '!p.IsRoot()'
    check_mutation hostfs '/^func move/,/^func / s/if dst\.IsZero() || dst\.IsRoot() {/if false {/' 'a.IsClean()' 'Precondition of call dst.Dir\(\) might not hold'
    check_mutation hostfs 's/return move(src, dst, nil)/return nil/' 'unix.NonReplacing()'
    check_mutation hostfs '/^func RemoveAll/,/^}/ s/if p\.IsZero() || p\.IsRoot() {/if false {/' 'p.IsZero() || p.IsRoot() ==> err != nil'
    check_mutation hostfs '/^func Unlink/,/^}/ s/if p\.IsZero() || p\.IsRoot() {/if false {/' 'p.IsZero() || p.IsRoot() ==> err != nil'
    check_mutation hostfs '/^func CheckDir/,/^}/ s/return err$/return nil/' 'p.IsZero() ==> err != nil'
    check_mutation hostfs '/^func MkdirExisting/,/^}/ s/Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|/Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|/' 'unix.OpenFlags(dir) ==' 'Assert might fail'
    check_mutation hostfs 's/if initial\.Mode&unix\.S_IFMT != unix\.S_IFREG/if false/' 'initial.Mode&unix.S_IFMT == unix.S_IFREG' 'Assert might fail'
    finish_negative
  fi

  if [[ "$negative_job" == internal/cmdexec ]]; then
    check_mutation cmdexec '/^func (r \*OS) Run(/,/^}/ s/.*@ publicCommand(c).*//' 'low(' 'Precondition of call c.Argv\(\) might not hold'
    check_mutation cmdexec 's/^\tif !secretOut {$/\tif true {/' 'secretOut ==> res.Stdout == nil'
    check_mutation cmdexec '/^func (c Command) Argv/,/^}/ s/out := \[\]string{string(c.prog)}/out := []string{""}/' 'out[0] == string(c.prog)' 'Loop invariant might not be established'
    check_mutation cmdexec '/^func permitsSecretStdin/,/^}/ s/argv\[1\] == "-n" \&\& //' 'argv[1] == "-n"'
    finish_negative
  fi

  if [[ "$negative_job" == internal/cockpitapi ]]; then
    check_mutation auth '/^func (p PeerPolicy) Authorize/,/^}/ s/p\.haveCaddy && c\.uid == p\.caddyUID/c.uid == p.caddyUID/' 'c.uid == 0 || (p.haveCaddy && c.uid == p.caddyUID)'
    check_mutation ids 's/Exact(s, inputrule.LowerHex, 24)/Exact(s, inputrule.Hex, 24)/' 'inputrule.ExactSpec(s, inputrule.LowerHex, 24)'
    check_mutation ids 's/Exact(s, inputrule.LowerHex, 64)/Exact(s, inputrule.Hex, 64)/' 'inputrule.ExactSpec(s, inputrule.LowerHex, 64)'
    check_mutation ids 's/Exact(s, inputrule.LowerHex, 48)/Exact(s, inputrule.LowerHex, 47)/' 'inputrule.ExactSpec(s, inputrule.LowerHex, 48)'
    check_mutation ids 's/if s != "off" && s != "on-demand" && s != "always" {/if false {/' 'res.String() == "off" || res.String() == "on-demand" || res.String() == "always"'
    check_mutation ids 's/if len(items) > 256 {/if len(items) > 257 {/' 'len(res.list) <= 256'
    check_mutation ids '/^func NewServiceID/,/^}/ s/if !routerule.ValidID(s) {/if false {/' '(err == nil) == routerule.IDSpec(s)'
    check_mutation ids '/^func NewActionName/,/^}/ s/if !routerule.ValidID(s) {/if false {/' 's == protectedRestartName || routerule.IDSpec(s)'
    check_mutation ids 's/if s != "status" \&\& s != "diff" \&\& s != "log" {/if s == "" {/' 's == "status" || s == "diff" || s == "log"'
    check_mutation ids 's/if s != "preview" \&\& s != "sync" \&\& s != "apply" {/if s == "" {/' 's == "preview" || s == "sync" || s == "apply"'
    check_mutation ids '/^func NewNote/,/^}/ s/ || containsNUL(s) {/ {/' 'nulFree(s)'
    check_mutation ids '/^func NewDevice(/,/^}/ s/ || containsNUL(s) {/ {/' 'nulFree(s)'
    finish_negative
  fi

  if [[ "$negative_job" == internal/keepass ]]; then
    check_mutation keepass 's/s.cli("mkdir", s.db.Path,/s.cli("mkdir", cmdexec.Int(len(lsRes.Stdout)), s.db.Path,/' 'low(extra[i].ArgValue())' 'Precondition of call s.cli\(.*might not hold'
    check_mutation keepass 's/^\t\treturn "authentik-secret-key"$/\t\treturn "authentik-bootstrap-token"/' 'res == e.KeySpec()'
    check_mutation keepass '/^func (d \*Database) Unlock/,/^}/ s/^\tif !res.OK() {$/\tif false {/' 'res.OK()' 'Assert might fail'
    check_mutation keepass 's/res = Group{s: n.String()}/res = Group{s: ""}/' 'res.ArgValue() == s'
    finish_negative
  fi

  if [[ "$negative_job" == internal/secret ]]; then
    check_mutation secret 's/func (Secret) String() (res string) { return Redacted }/func (Secret) String() (res string) { return "" }/' 'res == Redacted'
    check_mutation secret "s/b\[end-1\] == '\\\\n'/b[end-1] == 'x'/" 'len(res.View()) > 0 ==> res.View()[len(res.View())-1]'
    check_mutation validate "s/'@', '-':/'@', '-', ' ':/" 'res == atomSpec(c)'
    check_mutation validate 's/len(b) != digits || /len(b) > digits || /' 'len(s.View()) == digits'
    check_mutation password 's/utf8.RuneCount(b) < KeePassMinLength/utf8.RuneCount(b) < KeePassMinLength-1/' 'p.Inner().RuneCountSpec() >= KeePassMinLength'
    check_mutation password 's/case s.RuneCount() > MaxLineRunes:/case s.RuneCount() > MaxLineRunes+1:/' 's.RuneCountSpec() <= MaxLineRunes'
    check_mutation password 's/if len(buf) == maxRunes\*utf8.UTFMax {/if len(buf) == maxRunes*utf8.UTFMax+1 {/' 'len(buf) <= maxRunes*utf8.UTFMax' 'Loop invariant might not be preserved'
    check_mutation password 's/if c == 0 {/if false {/' 'buf[i] != 0' 'Loop invariant might not be preserved'
    check_mutation verifier 's/salt := make(\[\]byte, 16)/salt := make([]byte, 8)/' 'len(res.Salt) == 32'
    check_mutation verifier '/^func writeInputs/,/^}/ s/writeField(h, \[\]byte(a.Username))//' 'h.Written() == prefix ++ accountFields(accounts0[:i], all)' 'Loop invariant might not be preserved'
    check_mutation password 's/if eq {/if false {/' 'bytes.EqualFoldSpec('
    check_mutation password 's/if !utf8.Valid(buf) {/if false {/' 'res.ValidSpec()'
    check_mutation password '/^func failLine/,/^}/ s/zero(buf)//' 'buf[i] == 0'
    check_mutation secret '/^func grow/,/^}/ s/zero(dst)//' 'dst[i] == 0'
    check_mutation secret '/^func (s Secret) Destroy/,/^}/ s/zero(s\.b\.data)//' 'previous[i] == 0' 'Assert might fail'
    check_mutation collector '/) Wipe() {/,/^}/ s/zero(c.data)//' 'c.wiped()'
    check_mutation http "/) CutLine() /,/^}/ s/indexByte('\\\\n')/indexByte('x')/" "v[at] == '\\n'" 'Precondition of call splitLine\(.*might not hold'
    check_mutation payload_builder '/^func LoginLine/,/^}/ s/if !password.isText() {/if false {/' '(err == nil) == password.TextSpec()'
    check_mutation payload_builder "s/if c == '\"' || c == /if c == /" 'escaped(value0[:i+1]) == done ++ seq[byte]{ c }' 'Assert might fail'
    check_mutation sink '/^func ReadStagedZFSKey/,/^}/ s/unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)/unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)/' 'unix.OpenFlags(fd) ==' 'Assert might fail'
    check_mutation hash 's/return hex.EncodeToString(sum\[:\])/return hex.EncodeToString(sum[:31])/' 'len(res) == 64'
    check_mutation hash 's/return PHC{s: FromBytes(out)}, nil/return PHC{}, nil/' 'res.Inner().Mem()'
    check_mutation sink '/^func Lines/,/^}/ s/grow(out, 1), '"'"'\\n'"'"')/grow(out, 1), '"'"'\\r'"'"')/' 'seq(out) == linesView(seq(hs)[:i], all)' 'Loop invariant might not be preserved'
    check_mutation sink '/^func DiscloseToStdout/,/^}/ s/^\tzero(out)$//' 'out[i] == 0' 'Assert might fail'
    check_mutation sink '/^func InstallPrivateFile/,/^}/ s/unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)/unix.O_NONBLOCK|unix.O_CLOEXEC, 0)/' 'unix.OpenFlags(fd) ==' 'Assert might fail'
    check_mutation sink 's/if stat.Mode\&0o777 != 0o700 || int(stat.Uid) != uid {/if int(stat.Uid) != uid {/' 'stat.Mode&0o777 == 0o700' 'Assert might fail'
    finish_negative
  fi

  if [[ "$negative_job" == internal/unlockapi ]]; then
    check_mutation server '/^func activationRoute/,/^}/ s/ \&\& query == ""$//' 'allowed == (method == http.MethodPost'
    check_mutation server '/^func activationRoute/,/^}/ s/method == http.MethodPost/method == http.MethodGet/' 'allowed == (method == http.MethodPost'
    check_mutation request 's/len(origins) != 1 || r.Host == ""/len(origins) != 1/' 'nOrigins == 1 && r.Host != ""'
    check_mutation request 's/ || origins\[0\] != "https:\/\/"+r.Host {/ {/' 'origin == "https://"+r.Host'
    check_mutation request 's/if items\[i\] == AdminGroup {/if strings.HasPrefix(items[i], AdminGroup) {/' 'strings.SplitSpec(header, "|")[i] == AdminGroup' 'Assert might fail'
    check_mutation request 's/len(groups) == 1$/len(groups) >= 1/' 'nGroups == 1'
    check_mutation request 's/r.ContentLength > MaxBodyBytes {/r.ContentLength > MaxBodyBytes+1 {/' 'r.ContentLength <= MaxBodyBytes'
    check_mutation request 's/if r.ContentLength <= 0 {/if r.ContentLength < 0 {/' '0 < r.ContentLength'
    check_mutation request 's/if value.HasControl() {/if false {/' '!res.Password().Inner().HasControlSpec()'
    check_mutation server 's/return http.StatusUnauthorized/return http.StatusForbidden/' 'o == WrongPassword ==> res == http.StatusUnauthorized'
    check_mutation server 's/return 32 \* FailureBackoffBase/return 16 * FailureBackoffBase/' 'failures <= 6 ==> res == FailureBackoffBase * time.Duration(pow2(failures-1))'
    check_mutation server 's/(d + time.Second - 1) \/ time.Second/d \/ time.Second/' '1 <= res'
    check_mutation server 's/if wait > 0 {/if wait > 1 {/' 'gWait > 0 ==> aerr != nil'
    check_mutation server 's/ok = c.n < MaxConnections$/ok = c.n <= MaxConnections/' 'c.n <= MaxConnections' 'Fold might fail'
    check_mutation server 's/if !setupComplete {/if false {/' 'setupComplete' 'Assert might fail'
    check_mutation server 's/^\tif !locked {$/\tif false {/' 'locked' 'Assert might fail'
    check_mutation server 's/return Result{Outcome: TimedOut}/return Result{Outcome: TimedOut + 1}/' 'res.Outcome <= TimedOut'
    finish_negative
  fi

  if [[ "$negative_job" == internal/nassecrets ]]; then
    check_mutation commands 's/CmdShowNtfyPassword, CmdShowZFSKey, CmdShowZFSKeyStdin, CmdShowAuthentikBootstrap:/CmdShowNtfyPassword, CmdShowZFSKeyStdin, CmdShowAuthentikBootstrap:/' '!res == (c == CmdStatus'
    check_mutation commands '/^func ParseCommand/,/^}/ s/return 0, false/return CmdInit, true/' 'ok ==> name == "init"'
    check_mutation app 's/if code <= 0 || code > 255 {/if code < 0 || code > 255 {/' '1 <= res'
    check_mutation app 's/unix.LOCK_EX|unix.LOCK_NB/unix.LOCK_NB/' 'Permission to unix.Flocked() might not suffice'
    check_mutation activate 's/^\t\treturn ExitTerminate$/\t\treturn 0/' '1 <= res'
    check_mutation activate 's/v.stage("authentik", "api-token", api, accRoot, accRoot)/v.stage("authentik", "api-token", api, accAuthentik, accAuthentik)/' 'inTable' 'Precondition of call v\.stage\(.*might not hold'
    check_mutation activate '/^func (v \*activation) afterCommit/,/^}/ s/^\tif v.post == nil {$/\tif false {/' 'runtimeMode(v.mode)' 'Assert might fail'
    check_mutation activate 's/^\tif v.post.retireBootEnvironment {$/\tif true {/' 'v.post.retireBootEnvironment' 'Assert might fail'
    finish_negative
  fi

  if [[ "$negative_job" == internal/setupkp ]]; then
    check_mutation setupkp 's/if present \&\& dataset.holdsKey() {/if present \&\& false {/' 'dataset == DatasetUnencrypted' 'Assert might fail'
    check_mutation setupkp 's/err = hostfs.MoveDatabase(d.Path, aside, d.Progress)/err = nil/' 'Permission to unix.NonReplacing() might not suffice' 'Assert might fail'
    check_mutation setupkp 's/err != nil || created.Mode\&unix.S_IFMT != unix.S_IFREG/err != nil/' 'created.Mode&unix.S_IFMT == unix.S_IFREG' 'Assert might fail'
    check_mutation setupkp 's/if uid != 0 {/if uid != 1 {/' 'euid == 0'
    finish_negative
  fi

  if [[ "$negative_job" == internal/identityplan ]]; then
    check_mutation approval 's/^\tif r.spent {$/\tif false {/' '(ap == nil) == old(r.spent)'
    check_mutation approval 's/if a == nil || a.used || a.target.kind != kind/if a == nil || a.target.kind != kind/' 'a != nil && !old(a.used)'
    check_mutation approval 's/ || a.target.kind != kind || kind == NoKind {/ || kind == NoKind {/' 'old(a.target.kind) == kind'
    check_mutation authentik '/^func (r \*Read) ApproveCreateUser/,/^}/ s/if identityrule.Reserved(username) {/if false {/' '!identityrule.ReservedSpec(username) && !present'
    check_mutation authentik '/^func (r \*Read) ApproveCreateUser/,/^}/ s/^\tif present {$/\tif false {/' '!identityrule.ReservedSpec(username) && !present'
    check_mutation authentik '/^func (r \*Read) ApproveUpdateUser/,/^}/ s/if !active || !admin {/if false {/' 'administrators[at] != username'
    check_mutation authentik '/^func (r \*Read) ApproveUpdateUser/,/^}/ s/if !identityrule.ValidKey(ref) {/if false {/' 'identityrule.ValidKeySpec(ref) && (active || !admin)'
    check_mutation authentik '/^func (r \*Read) ApprovePassword/,/^}/ s/if identityrule.Reserved(username) {/if false {/' '!identityrule.ReservedSpec(username) && identityrule.ValidKeySpec(ref)'
    check_mutation authentik '/^func (r \*Read) ApproveDeactivate/,/^}/ s/if !managed {/if false {/' 'managed && identityrule.ValidKeySpec(ref)'
    check_mutation authentik '/^func (r \*Read) ApproveDeactivate/,/^}/ s/if !other {/if false {/' 'administrators[at] != username'
    check_mutation authentik 's/if !member(administrators, replacement) {/if false {/' 'replacement elem seq(administrators)'
    check_mutation authentik 's/if identityrule.Reserved(replacement) {/if false {/' '!identityrule.ReservedSpec(replacement)'
    check_mutation authentik 's/ || superuser != (name == administrators) {/ {/' 'superuser == (name == administrators)'
    check_mutation authentik 's/ || enabledAdministrators != 0 {/ {/' 'enabledAdministrators == 0'
    check_mutation authentik '/^func (r \*Read) ApproveRoleGrant/,/^}/ s/ || !active {/ {/' 'userType == ServiceAccountType && active'
    check_mutation authentik 's/if tokenUser != userRef {/if false {/' 'tokenUser == userRef'
    check_mutation authentik 's/^\tif name != PortalProvider \&\& name != CockpitProvider \&\& name != SetupProvider {$/\tif false {/' 'name == PortalProvider || name == CockpitProvider || name == SetupProvider'
    check_mutation authentik 's/^\tif slug != PortalSlug \&\& slug != CockpitSlug \&\& slug != SetupSlug {$/\tif false {/' 'slug == PortalSlug || slug == CockpitSlug || slug == SetupSlug'
    check_mutation authentik 's/^\tif !embedded {$/\tif false {/' 'embedded && identityrule.ValidKeySpec(ref)'
    check_mutation authentik 's/if name != identityrule.AutomationUser {/if false {/' 'name == identityrule.AutomationUser'
    check_mutation syncthing '/^func (r \*Read) ApprovePutFolder/,/^}/ s/; found {/; false {/' '!(id elem seq(observed)) || (id elem seq(owned))'
    check_mutation syncthing '/^func (r \*Read) ApprovePutDevice/,/^}/ s/; found {/; false {/' '!(id elem seq(observed)) || (id elem seq(owned))'
    check_mutation syncthing '/^func (r \*Read) ApproveDeleteFolder/,/^}/ s/if !identityrule.MayDelete(id, owned, observed, desired) {/if false {/' '(id elem seq(owned)) && (id elem seq(observed)) && !(id elem seq(desired))'
    check_mutation syncthing '/^func (r \*Read) ApproveDeleteDevice/,/^}/ s/if !identityrule.MayDelete(id, owned, observed, desired) {/if false {/' 'identityrule.ValidDeviceSpec(id) && (id elem seq(owned)) && (id elem seq(observed)) && !(id elem seq(desired))'
    check_mutation syncthing 's/if !required {/if false {/' 'Assertion required might not hold'
    finish_negative
  fi

  if [[ "$negative_job" == internal/identityrule ]]; then
    check_mutation names '/^func Reserved(/,/^}/ s/ || s == AutomationUser || / || /' 'res == ReservedSpec(s)'
    check_mutation names "/^func ValidKey/,/^}/ s/ \&\& c != '-' {/ \&\& c != '-' \&\& c != '.' {/" 'keySpec(s[' 'Loop invariant might not be preserved'
    check_mutation names "/^func ValidDevice/,/^}/ s/if c != '-' {/if false {/" 'deviceSpec(' 'Loop invariant might not be preserved'
    check_mutation names 's/if !setuprule.ValidUsername(user) {/if false {/' 'len(user) <= 64'
    check_mutation endpoint 's/if value > maxPort {/if false {/' 'value <= maxPort' 'Loop invariant might not be preserved'
    check_mutation endpoint 's/if port < 1 || port > maxPort {/if port < 1 {/' 'e.Loopback()'
    check_mutation endpoint "s/ \&\& c != '~' \&\& c != '-' / \&\& c != '~' \&\& c != '-' \&\& c != '@' /" 'pathSpec(path[' 'Loop invariant might not be preserved'
    check_mutation endpoint "/^func ValidPublicHost/,/^}/ s/ \&\& c != '-' {/ \&\& c != '-' \&\& c != '\/' {/" 'hostSpec(s[' 'Loop invariant might not be preserved'
    check_mutation retry 's/^\treturn maxDelay$/\treturn 0/' 'minDelay <= res'
    check_mutation retry 's/ \&\& status != 408) {/) {/' '!readOnly && res == Refused'
    check_mutation retry 's/return readOnly \&\& attempt/return attempt/' 'res == (readOnly'
    check_mutation accounts 's/^\twanted.Disabled = false$//' '!res.Disabled'
    check_mutation accounts 's/return false \/\*@, 0 @\*\//return true \/*@, 0 @*\//' 'administrators[at] != leaving'
    check_mutation accounts 's/if status != "failed" {/if false {/' 'res == (status == "failed"'
    check_mutation ownership 's/ \&\& !contains(owned, name) {/ {/' '!(res elem seq(owned))'
    check_mutation ownership 's/return contains(owned, name) \&\& /return /' 'name elem seq(owned)'
    check_mutation ownership 's/^\tif foreign {/\tif false {/' 'ok ==> !foreign'
    check_mutation ownership 's/^\tif len(claimants) != 1 {/\tif len(claimants) == 0 {/' 'len(claimants) != 1 ==> owner == holder'
    check_mutation address 's/if net == 0 || net == 127 || net > 223 {/if net == 0 || net > 223 {/' 'v4Spec(s, from, to, a, b, c)'
    check_mutation address 's/if net == 169 \&\& sub == 254 {/if false {/' 'v4Spec(s, from, to, a, b, c)'
    check_mutation address "s/\[from\] != 'f' || (s/[from] != 'f' \&\& (s/" 'v6Spec(s, from, to)'
    check_mutation address 's/ || s\[start:to\] == localName {/ {/' 'dnsSpec(s, from, to, label)'
    check_mutation address "s/if start == to || !('a' <= s\[start\] \&\& s\[start\] <= 'z') || /if start == to || /" 'dnsSpec(s, from, to, label)'
    check_mutation groups "s/ || c == '|' || c == ',' {/ || c == ',' {/" 'plainSpec(s[' 'Loop invariant might not be preserved'
    check_mutation ownership 's/if observed\[i\] != local \&\& !contains(wanted, observed\[i\]) {/if false {/' 'o[j] == local' 'Loop invariant might not be preserved'
    finish_negative
  fi

  if [[ "$negative_job" == internal/setuprule ]]; then
    check_mutation names 's/ || !isLetter(s\[0\]) {$/ {/' 'res == (1 <= len(s)'
    check_mutation names 's/return identifier(s, 64) }/return identifier(s, 65) }/' 'len(s) <= 64'
    check_mutation names 's/ || s == "log" || / || /' '!reservedPool(s)'
    check_mutation names 's/if !syspath.StartsComponent(s, i+1) {/if false {/' 'syspath.ComponentSpec(s, j+1)' 'Loop invariant might not be preserved'
    check_mutation devices 's/return a == b }/return a.Path == b.Path }/' 'res == (a == b)'
    check_mutation devices 's/return a.Path == b.Path || a.MajorMinor == b.MajorMinor$/return a.Path == b.Path/' 'res == (a.Path == b.Path || a.MajorMinor == b.MajorMinor)'
    check_mutation devices 's/if confirmed\[i\] == path {/if confirmed[i] == path || i == 0 {/' 'res == confirms(confirmed, path)'
    check_mutation devices 's/^\tif started {/\tif false {/' '!started'
    check_mutation devices 's/^\tif !destructive {/\tif false {/' 'destructive'
    check_mutation limits 's/return retain > 0 \&\& /return /' 'res == (retain > 0'
    check_mutation line 's/ || raw\[i\] == 0x7f {/ {/' 'raw[j] != 0x7f' 'Loop invariant might not be preserved'
    check_mutation recovery 's/return p.Status == "running" ||/return/' '"running" ==> res'
    check_mutation topology 's/^\t\treturn 4$/\t\treturn 3/' 'res == minimumSpec(topology)'
    check_mutation topology 's/case !create \&\& (devices != 0 || wipe):/case !create \&\& devices != 0:/' 'devices == 0 && !wipe'
    check_mutation topology 's/case devices < least:/case devices < 1:/' 'devices >= minimumSpec(topology)'
    check_mutation topology 's/ \&\& ashift <= 16 }/ \&\& ashift <= 17 }/' 'res == (9 <= ashift'
    finish_negative
  fi

  if [[ "$negative_job" == internal/staterule ]]; then
    check_mutation names 's/if len(s) > MaxMemberNameBytes {/if false {/' 'len(s) <= MaxMemberNameBytes'
    check_mutation names 's/if _, err := syspath.NewRel(s); err != nil {/if false {/' 'syspath.RelSpec(s)'
    check_mutation names "s/ \&\& (c < 'a' || c > 'f') {/ {/" 'res == (len(s) == n'
    check_mutation names "s/ || s\[0\] < 'a' || s\[0\] > 'z' {/ {/" "'a' <= s[0]"
    check_mutation limits 's/if size < 0 || size > limit-total {/if size < 0 {/' 'ok == (0 <= size'
    check_mutation limits 's/if bundle > MaxArchiveBytes {/if bundle > 4*MaxArchiveBytes {/' 'expanded+3*bundle <= 4*MaxArchiveBytes' 'Assert might fail'
    check_mutation limits 's/res = 1 + (required-1)\/blockSize/res = (required-1)\/blockSize/' 'res*blockSize >= required'
    finish_negative
  fi

  if [[ "$negative_job" == internal/stateio ]]; then
    check_mutation extract 's/if !staterule.ValidMemberName(name) || size < 0 /if size < 0 /' 'syspath.RelSpec(name)'
    check_mutation extract 's/if _, found := e.seen\[name\]; found {/if false {/' '!old(e.Seen(name))'
    check_mutation extract 's/if !staterule.ValidMemberName(name) || size < 0 || /if !staterule.ValidMemberName(name) || /' '0 <= size' 'Precondition of call finishFile\(.*might not hold'
    check_mutation signature 's/if err != nil || !hmac.Equal(sum, expected) {/if err != nil {/' 'hmac.Equal(sum, expected)' 'Assert might fail'
    check_mutation verify 's/if len(raw) < 64 || len(raw) > 256 {/if len(raw) > 256 {/' '64 <= len(raw)' 'Assert might fail'
    check_mutation authority '/^func capturePolicies/,/^}/ s/^\tif err != nil {$/\tif false {/' 'acc(policies)' 'Assignment might fail'
    finish_negative
  fi

  if [[ "$negative_job" == internal/restorerule ]]; then
    check_mutation member "s/if typeflag != TypeReg \&\& typeflag != TypeDir {/if typeflag != TypeReg \&\& typeflag != TypeDir \&\& typeflag != '2' {/" 'res == MemberSpec('
    check_mutation member '/^func Member(/,/^}/ s/if sparse {/if false {/' 'res == MemberSpec('
    check_mutation member '/^func Member(/,/^}/ s/if duplicate {/if false {/' 'res == MemberSpec('
    check_mutation member 's/if index > maxIndex {/if false {/' 'res == MemberSpec('
    check_mutation member '/^func Member(/,/^}/ s/if !nameOK {/if false {/' 'res == MemberSpec('
    check_mutation member 's/^\tif !ok {$/\tif false {/' 'res == MemberSpec('
    check_mutation member 's/return name\[:len(name)-1\]/return name/' 'res == name[:len(name)-1]'
    check_mutation payload 's/if contains(names, names\[i\], i) {/if false {/' '!(entry[j] elem entry[:j])' 'Loop invariant might not be preserved'
    check_mutation payload 's/^\t\t\treturn i, true$/\t\t\treturn 0, true/' 'names[idx] == name'
    check_mutation payload 's/^\treturn 0, false$/\treturn 0, true/' 'names[idx] == name'
    check_mutation payload '/^func SameSet/,/^}/ s/if len(expected) != len(actual) {/if false {/' 'res == SameSetSpec('
    check_mutation payload 's/if !contains(expected, actual\[i\], len(expected)) {/if false {/' 'actualAtEntry[j] elem expectedAtEntry' 'Loop invariant might not be preserved'
    check_mutation payload 's/if !contains(actual, expected\[i\], len(actual)) {/if false {/' 'expectedAtEntry[j] elem actualAtEntry' 'Loop invariant might not be preserved'
    check_mutation payload '/^func TopLevel/,/^}/ s/(names\[0\] == PayloadRoot \&\& names\[1\] == BundleManifest)/true/' 'res == TopLevelSpec('
    check_mutation payload 's/if !found\[i\] || expected\[i\] != actual\[i\] {/if !found[i] {/' 'VerifiedSpec(foundAtEntry[j], expectedAtEntry[j], actualAtEntry[j])' 'Loop invariant might not be preserved'
    check_mutation payload 's/if !found\[i\] || expected\[i\] != actual\[i\] {/if expected[i] != actual[i] {/' 'VerifiedSpec(foundAtEntry[j], expectedAtEntry[j], actualAtEntry[j])' 'Loop invariant might not be preserved'
    check_mutation gate 's/return schema == wantSchema \&\& registry == wantRegistry/return schema <= wantSchema \&\& registry == wantRegistry/' 'res == (schema == wantSchema'
    check_mutation gate "s/return n > 0 \&\& n == m \&\& producer\[:n\] == current\[:m\]/return n > 0 \&\& n == m/" 'res == CompatibleSpec('
    check_mutation gate "s/if a == 0 || a >= len(s) || s\[a\] != '\.' {/if a >= len(s) || s[a] != '.' {/" 'res == PrefixSpec(s)'
    check_mutation gate "s/s\[j\] > '9'/s[j] > 'a'/" 'digitEnd(s, i) == digitEnd(s, j)' 'Loop invariant might not be preserved'
    check_mutation gate '/^func Prune/,/^}/ s/return !pinned \&\& (index >= retain || expired)/return index >= retain || expired/' 'res == PruneSpec('
    finish_negative
  fi

  if [[ "$negative_job" == internal/oplockrule ]]; then
    check_mutation oplockrule '/^func Known/,/^}/ s/ || name == "update"//' 'res == KnownSpec(name)'
    check_mutation oplockrule 's/"first-start", "identity"/"identity", "first-start"/' 'res[k] == knownAt(k)'
    check_mutation oplockrule 's/if !Known(classes\[i\]) {/if false {/' 'KnownSpec(classes[j])' 'Loop invariant might not be preserved'
    check_mutation oplockrule 's/slots\[n\] = nameAt(k)/slots[n] = nameAt(0)/' 'entry[RankSpec(slots[j])]' 'Loop invariant might not be preserved'
    check_mutation oplockrule 's/if present\[k\] {/if true {/' 'entry[RankSpec(slots[j])]' 'Loop invariant might not be preserved'
    check_mutation oplockrule 's/present\[k\] = contains(classes, nameAt(k))/present[k] = true/' 'present[j] == (knownAt(j) elem entry)' 'Loop invariant might not be preserved'
    check_mutation oplockrule 's/if len(token) != 32 {/if len(token) != 31 {/' 'res == TokenSpec(token)'
    check_mutation oplockrule "s/(c < 'a' || c > 'f')/(c < 'A' || c > 'f')/" 'hexSpec(token[j])' 'Loop invariant might not be preserved'
    check_mutation oplockrule '/^func Covers/,/^}/ s/if contains(held, Appliance) {/if false {/; /invariant !(Appliance elem seq(held))/d' 'res == CoverSpec(seq(held), seq(requested))'
    check_mutation oplockrule '/^func Covers/,/^}/ s/if !contains(held, requested\[i\]) {/if false {/' 'seq(requested)[j] elem seq(held)' 'Loop invariant might not be preserved'
    check_mutation oplockrule 's/if recordToken != token {/if false {/' 'res == AdmitSpec('
    check_mutation oplockrule 's/if !lockHeld {/if false {/' 'res == AdmitSpec('
    check_mutation oplockrule 's/if !heldOK || !Covers(held, requested) {/if !Covers(held, requested) {/' 'res == AdmitSpec('
    check_mutation oplockrule '/^func TrustedRoot/,/^}/ s/ \&\& mode == RootMode//' 'res == TrustedRootSpec('
    check_mutation oplockrule '/^func OverrideAllowed/,/^}/ s/euid != 0 || unprivilegedMode/true/' 'res == OverrideSpec('
    check_mutation runrule '/^func Decide/,/^}/ s/if tokenPresent {/if false {/' 'res == PlanSpec('
    check_mutation runrule '/^func Decide/,/^}/ s/if !commandGiven {/if false {/' 'res == PlanSpec('
    check_mutation runrule 's/if !strings.HasPrefix(environment\[i\], prefix) {/if true {/' '!prefixed(out[j], prefix)' 'Loop invariant might not be preserved'
    check_mutation runrule 's/if !strings.HasPrefix(environment\[i\], prefix) {/if false {/' 'environment[j] elem seq(out)[:n]' 'Loop invariant might not be preserved'
    check_mutation runrule 's/^\treturn DefaultPath$/\treturn ""/' 'res == PathSpec(seq(environment))'
    check_mutation runrule "s/if name\[i\] == '\/' {/if false {/" "name[j] != '/'" 'Loop invariant might not be preserved'
    check_mutation runrule 's/dir = "\."/dir = ""/' 'out[j] == DirSpec(dirs[j]) + "/" + name' 'Loop invariant might not be preserved'
    check_mutation runrule 's/return \[\]string{name}, true/return []string{name}, false/' 'direct == SlashSpec(name)'
    finish_negative
  fi

  if [[ "$negative_job" == internal/opjournalrule ]]; then
    check_mutation opjournalrule '/^func Decide(/,/^}/ s/if !fingerprintOK {/if false {/' 'res == OpenSpec('
    check_mutation opjournalrule '/^func Decide(/,/^}/ s/if manual {/if false {/' 'res == OpenSpec('
    check_mutation opjournalrule '/^func Decide(/,/^}/ s/if !schemaOK {/if false {/' 'res == OpenSpec('
    check_mutation opjournalrule '/^func DecideAcknowledge/,/^}/ s/if !awaiting {/if false {/' 'res == AcknowledgeSpec('
    check_mutation opjournalrule '/^func DecideRecover/,/^}/ s/if !fingerprintOK {/if false {/' 'res == RecoverSpec('
    check_mutation opjournalrule '/^func DecideRecover/,/^}/ s/if !awaiting {/if false {/' 'res == RecoverSpec('
    finish_negative
  fi

  if [[ "$negative_job" == internal/firewallrule ]]; then
    check_mutation firewallrule 's/return port == 443 || port == 5353$/return port == 443/' 'res == ManagementSpec(port, protocol)'
    check_mutation firewallrule 's/return (first <= 22 \&\& 22 <= last) || /return /' 'res == ClaimsSpec(first, last, protocol)'
    check_mutation firewallrule 's/if value > maxPort {/if value > maxPort+1 {/' 'value <= maxPort' 'Loop invariant might not be preserved'
    check_mutation firewallrule 's/if p.Target != AdminTarget || p.Priority != AdminPriority || /if p.Target != AdminTarget || /' 'p.Priority == AdminPriority'
    check_mutation firewallrule 's/ports\[4\] != (Port{5353, 5353, "udp"}) {/ports[4].First != 5353 {/' 'ports[4] == managementAt(4)'
    check_mutation firewallrule 's/if p.Priority <= AdminPriority {/if p.Priority < AdminPriority {/' 'p.Priority > AdminPriority'
    check_mutation firewallrule 's/ \&\& p.Ingress != lan {/ \&\& false {/' 'p.Ingress == lan'
    check_mutation firewallrule 's/lan == "" || lan == HostZone || p.Ingress != lan {/lan == "" || lan == HostZone {/' 'p.Ingress == lan'
    check_mutation firewallrule 's/if len(forwards) != 0 || richRules != 0 {/if len(forwards) != 0 {/' 'richRules == 0'
    check_mutation firewallrule 's/if isolated \&\& ClaimsSensitive(/if false \&\& ClaimsSensitive(/' 'hostSafe(p.Ingress, toHost[k])' 'Assert might fail'
    check_mutation firewallrule 's/if !isolated \&\& ClaimsManagement(t.First/if false \&\& ClaimsManagement(t.First/' 'hostSafe(p.Ingress, toHost[k])' 'Assert might fail'
    check_mutation firewallrule 's/ || (protocol == "udp" \&\& first <= 5353 \&\& 5353 <= last)$//' 'res == SensitiveSpec(first, last, protocol)'
    check_mutation firewallrule 's/if p.Egress != HostZone {/if true {/' 'hostSafe(p.Ingress, toHost[k])'
    finish_negative
  fi

  if [[ "$negative_job" == internal/routerule ]]; then
    check_mutation routerule 's/^\tif k == 0 {$/\tif false {/' 'res == atSpec(s, k)'
    check_mutation routerule 's/k == s.Require + 1 ? Step{StripIdentity, 0} :/k == s.Require + 1 ? Step{ForwardAuth, 0} :/; /^\t\t\tcase 1:$/{n;s/StripIdentity/ForwardAuth/}' 'k == s.Require + 2'
    check_mutation routerule 's/^\tcase "upstream":$/\tcase "upstreamx":/' 'ok == ModeSpec(mode)'
    check_mutation routerule 's/if FindFold(registry, name) >= 0 {/if false {/' 'staticSpec(fixed[i], registry)' 'Assert might fail'
    check_mutation routerule "s/ || name\[0\] == '?' {/ {/" 'staticSpec(fixed[i], registry)' 'Assert might fail'
    check_mutation routerule 's/if lower(a\[i\]) != lower(b\[i\]) {/if a[i] != b[i] {/' 'res == foldSpec(a, b)'
    check_mutation routerule 's/return c + 32$/return c + 31/' 'res == lowerSpec(c)'
    check_mutation routerule 's/if len(claimed) != 0 \&\& auth != Identity {/if false {/' 'len(claimed) == 0 || s.Auth == Identity'
    check_mutation routerule 's/if FindExact(registry, claimed\[i\]) < 0 {/if false {/' 'hasExact(registry, claimed[j])' 'Loop invariant might not be preserved'
    check_mutation routerule 's/if onDemand \&\& auth == Upstream {/if false {/' '!(onDemand && s.Auth == Upstream)'
    check_mutation routerule 's/ || !NoPipe(required) {/ {/' 'pipeFree(required)'
    check_mutation routerule "s/ \&\& c != '-' {/ {/" 'res == IDSpec(s)'
    check_mutation routerule 's/if items\[i\] == capability || items\[i\] == admin {/if items[i] == capability {/' '!entryGrants(' 'Loop invariant might not be preserved'
    check_mutation routerule "s/if s\[i\] == '|' {/if false {/" "s[j] != '|'" 'Loop invariant might not be preserved'
    check_mutation routerule 's/return len(admin) > 0 \&\& NoPipe(admin)/return NoPipe(admin)/' 'len(admin) > 0'
    check_mutation routerule 's/for i := 0; i < 10; i++ {/for i := 0; i < 9; i++ {/' 'hasFold(registry, requiredAt(k))'
    finish_negative
  fi

  if [[ "$negative_job" == internal/firststartrule ]]; then
    check_mutation storage 's/^\tif !createPool {$/\tif false {/' '!poolPresent && createPool && destructive && !started'
    check_mutation storage 's/^\tif poolPresent {$/\tif false {/' 'v == NoPool ==> !poolPresent && !createPool'
    check_mutation storage 's/return approved, Create \/\*@, approved.Devices() @\*\//return setuprule.ApprovedDevices{}, Create \/*@, nil @*\//' 'len(disks) > 0 && len(disks) == len(o.disks)'
    check_mutation storage 's/return Observed{disks: copyDisks(captured)}/return Observed{disks: copyDisks(captured[:0])}/' 'len(res.disks) == len(captured)'
    check_mutation storage 's/^\t\tres\[base+4\] = "-"$/\t\tres[base+4] = ""/' 'wrote(res, base, disk)'
    check_mutation storage 's/res\[5\] = strconv.Itoa(len(d))/res[5] = strconv.Itoa(len(d) - 1)/' 'res[5] == strconv.ItoaSpec(len(d))' 'Loop invariant might not be established'
    check_mutation storage 's/putDisk(res, 6+6\*i, d\[i\])/putDisk(res, 6+6*i, d[0])/' 'wrote(res, 6+6*j, d[j])' 'Loop invariant might not be preserved'
    check_mutation storage 's/^\tif stepStarted \&\& recorded != "" {$/\tif recorded != "" {/' 'approved > 0 ==> res == MutationCreate'
    check_mutation storage 's/return hasStep \&\& recorded != ""/return hasStep \&\& recorded == MutationCreate/' 'res == (hasStep && recorded != "")'
    check_mutation storage 's/recorded != MutationReuse }/recorded == MutationCreate }/' 'res == (recorded != MutationReuse)'
    finish_negative
  fi

  if [[ "$negative_job" == internal/firstrunrule ]]; then
    check_mutation steps '/^func ManualRecovery/,/^}/ s/step == StepStorage || //' 'res == ManualRecoverySpec(step)'
    check_mutation steps 's/if !hasAll(done, StepRuntime, StepAdministrator, StepIdentityDatabases, StepPermanentAuthority) {/if false {/' 'res == CompleteSpec('
    check_mutation steps 's/return !preflight || contains(done, StepPreflight)/return true/' 'res == CompleteSpec('
    check_mutation steps 's/return contains(done, a) \&\& contains(done, b) \&\& contains(done, c) \&\& contains(done, d)/return contains(done, a) \&\& contains(done, b) \&\& contains(done, c)/' 'd elem seq(done)'
    check_mutation steps 's/if runPreflight \&\& !skip {/if runPreflight {/' 'ran == (runPreflight && !skip)'
    check_mutation steps 's/|| status == "resuming"$/|| status == "resuming" || status == "failed"/' 'res == (status == "pending"'
    check_mutation admit 's/^\tif journalComplete {$/\tif false {/' 'res == Proceed ==> !stateUnreadable'
    check_mutation admit 's/^\tif sameDigest {$/\tif true {/' 'recorded && sameDigest'
    check_mutation admit '/^func JobWrite/,/^}/ s/(existing == "running" \&\& (next == "complete" || next == "failed"))/(existing != "" \&\& next != "running")/' 'res == JobWriteSpec(existing, next)'
    check_mutation admit 's/if len(s) != n {/if len(s) > n {/' 'res ==> len(s) == n'
    check_mutation admit "s/c <= 'f')) {/c <= 'g')) {/" 'hexSpec(s[j])' 'Loop invariant might not be preserved'
    check_mutation accounts 's/return setuprule.ValidUsername(name) \&\& !identityrule.Reserved(name)/return setuprule.ValidUsername(name)/' '!identityrule.ReservedSpec(name)'
    check_mutation accounts 's/return err == nil/return true/' 'syspath.AccountSpec(name)'
    finish_negative
  fi

  if [[ "$negative_job" == internal/v2policy ]]; then
    check_mutation path 's/if value\[i\] < 0x20 || value\[i\] == 0x7f {/if false {/' '!syspath.ControlSpec(value[j])' 'Loop invariant might not be preserved'
    check_mutation path "s/if len(value) == 0 || value\[0\] != '\/' {/if len(value) == 0 {/" 'res == PathSpec(value)'
    check_mutation path 's/if path\[i\] != root\[i\] {/if false {/' 'path[j] == root[j]' 'Loop invariant might not be preserved'
    check_mutation path "s/return path\[n\] == '\/'/return true/" 'res == BeneathSpec(root, path)'
    check_mutation path 's/^\tif !Beneath(root, value) {/\tif false {/' 'res == ContainedSpec(root, value)'
    check_mutation path 's/^\t\/\/ @ cleanHasNoDotSegment(value)$//' '!HasDotSegmentSpec(value)'
    check_mutation route 's/^\t_ = syspath.MustAbs("\/outpost.goauthentik.io")$//' 'syspath.CleanSpec(root)' 'Precondition of call .* might not hold'
    check_mutation names 's/if items\[i\] == s {/if false {/' 'items[j] != s' 'Loop invariant might not be preserved'
    check_mutation names 's/return capability == AccessCapability || Contains/return Contains/' 'res == (capability == AccessCapability'
    check_mutation route '/^func unsafeByte/,/^}/ s/ || c == '"'#'"'//' 'res == unsafeAt(s, i)'
    check_mutation route '/case 0xE3:/{n;s/ \&\& s\[i+2\] == 0x80//}' 'res == unsafeAt(s, i)'
    check_mutation route '/^func unsafeByte/,/^}/ s/ || c == '"'{'"'//' 'res == unsafeAt(s, i)'
    check_mutation route 's/if unsafeByte(s, i) {/if false {/' '!unsafeAt(s, j)' 'Loop invariant might not be preserved'
    check_mutation route "/^func DotSegment/,/^}/ s/s\[i+1\] == '\/' || //" '!DotSegmentAt(s, j)' 'Loop invariant might not be preserved'
    check_mutation route 's/^\tif !decodeOK {/\tif false {/' 'res == RouteSpec(raw, decoded, decodeOK)'
    check_mutation route 's/^\tif Unsafe(decoded) {/\tif false {/' 'res == RouteSpec(raw, decoded, decodeOK)'
    check_mutation route 's/^\treturn Beneath(OutpostPrefix, canonical)/\treturn Beneath(canonical, OutpostPrefix)/; s/func Outpost(canonical string) (res bool) { return Beneath(OutpostPrefix, canonical) }/func Outpost(canonical string) (res bool) { return Beneath(canonical, OutpostPrefix) }/' 'syspath.CleanSpec(root)' 'Precondition of call .* might not hold'
    check_mutation route 's/return !owner \&\& Beneath(prefix, canonical)/return Beneath(prefix, canonical)/' 'res == (!owner'
    check_mutation route 's/ || rooted {/ {/' 'RegisterSpec(registered, canonical) == RegisterOK' 'Assert might fail'
    check_mutation route 's/^\t\tif !Declared(listed, capability) {/\t\tif false {/' 'res == AuthSpec(mode, named, capability, listed)'
    check_mutation route 's/^\tif named {/\tif false {/' 'res == AuthSpec(mode, named, capability, listed)'
    check_mutation path 's/if Beneath(roots\[i\], path) || Beneath(path, roots\[i\]) {/if Beneath(roots[i], path) {/' '!OverlapSpec(roots[j], path)' 'Loop invariant might not be preserved'
    finish_negative
  fi

  if [[ "$negative_job" == internal/v2service ]]; then
    check_mutation storage "s/ \&\& s\[i+5\] == '}' {/ {/" 'userAt(s, i)' 'Assert might fail'
    check_mutation storage 's/if (stateClass == "cache" || stateClass == "ephemeral") \&\& backupEnabled {/if stateClass == "cache" \&\& backupEnabled {/' 'res == ResourceSpec('
    check_mutation storage 's/if consistency == "zfs-snapshot" \&\& !hasDataset {/if false {/' 'res == ResourceSpec('
    check_mutation storage 's/^\tif v2policy.Contains(mounts, mount) {/\tif false {/' 'res == AttachSpec('
    check_mutation storage 's/^\tif runtime == "vm" \&\& !hasTag {/\tif false {/' 'res == AttachSpec('
    check_mutation storage 's/return use != "file" || hasMount/return use != "file"/' 'res == (use != "file" || hasMount)'
    check_mutation storage '/^func Unit/,/^}/ s/^\tif _, err := syspath.NewUnit(unit); err != nil {/\tif false {/' 'res == (syspath.UnitSpec(unit) && unitSuffixSpec(unit) && !ReservedUnitSpec(unit)'
    check_mutation storage 's/^\treturn !ReservedUnit(unit) \&\& !strings.HasPrefix(unit, GeneratedPrefix)/\treturn !strings.HasPrefix(unit, GeneratedPrefix)/' 'res == (syspath.UnitSpec(unit) && unitSuffixSpec(unit) && !ReservedUnitSpec(unit)'
    check_mutation storage '/^func Owned/,/^}/ s/strings.HasPrefix(unit, GeneratedPrefix) || //' 'res == (syspath.UnitSpec(unit) && unitSuffixSpec(unit) && (generatedSpec(unit)'
    check_mutation storage '/^func ReservedUnit/,/^}/ s/strings.HasPrefix(unit, "sshd") || //' 'res == ReservedUnitSpec(unit)'
    check_mutation storage 's/^\tif _, err := syspath.NewAbs(executable); err != nil {/\tif false {/' 'res == (syspath.CleanSpec(executable)'
    check_mutation network 's/^\tif firewallrule.ClaimsManagement(first, last, protocol) {/\tif firewallrule.ClaimsManagement(first, first, protocol) {/' 'res == ListenerSpec('
    check_mutation network 's/if !single \&\& hasTarget {/if false {/' 'res == ListenerSpec('
    check_mutation network '/^func Listener/,/^}/ s/ || last < first//' 'res == ListenerSpec('
    check_mutation network '/^func Listener/,/^}/ s/ || (single \&\& first != last)//' 'res == ListenerSpec('
    check_mutation network '/^func Listener/,/^}/ s/first < 1 || last > 65535 || //' 'res == ListenerSpec('
    check_mutation network '/^func Listener/,/^}/ s/if protocol != "tcp" \&\& protocol != "udp" {/if false {/' 'res == ListenerSpec('
    check_mutation network 's/^\tif vlan \&\& !bridge {/\tif false {/' 'res == NetworkSpec('
    check_mutation network 's/^\t\t} else if !bridge {/\t\t} else if false {/' 'res == NetworkSpec('
    check_mutation network 's/^\t\t\tif endpoints {/\t\t\tif false {/' 'res == NetworkSpec('
    check_mutation network '/^func ManagedBridge/,/^}/ s/ || runtime == "compose")$/)/' 'res == ManagedBridgeSpec(managed, runtime)'
    check_mutation service 's/if mode != "passthrough" || !PCISelector(device) {/if !PCISelector(device) {/' 'res == AcceleratorSpec('
    check_mutation service '/^func PCISelector/,/^}/ s/len(s) == 16/len(s) >= 16/' 'res == pciAt(s)'
    check_mutation service '/^func isHexByte/,/^}/ s/ || (.A. <= c \&\& c <= .F.)//' 'res == hexByteSpec(c)'
    check_mutation service 's/^\t\treturn WorkloadKind$/\t\treturn WorkloadOK/' 'res == WorkloadSpec('
    check_mutation service 's/^\tif condition != "started" \&\& condition != "ready" \&\& condition != "completed" {/\tif false {/' 'res == DependencySpec('
    check_mutation service '/^func Accelerator/,/^}/ s/if mode != "shared" {/if false {/' 'res == AcceleratorSpec('
    check_mutation service '/^func Accelerator/,/^}/ s/if mode != "shared" {/if mode == "passthrough" {/' 'res == AcceleratorSpec('
    check_mutation service 's/if hasActivation || hasIdle || schedules >= 0 {/if hasActivation || hasIdle || schedules > 0 {/' 'res == WorkloadSpec('
    check_mutation service 's/^\t\tif runtime != "oci" {/\t\tif false {/' 'res == WorkloadSpec('
    check_mutation service 's/^\tif target == id {/\tif false {/' 'res == DependencySpec('
    check_mutation service 's/^\tif v2policy.Contains(earlier, target) {/\tif false {/' 'res == DependencySpec('
    check_mutation service 's/^\tif enabled \&\& !targetEnabled {/\tif false {/' 'res == DependencySpec('
    check_mutation service 's/^\tif !known {/\tif false {/' 'res == DependencySpec('
    check_mutation ports 's/claims\[i\].First <= c.Last \&\& c.First <= claims\[i\].Last/claims[i].First <= c.First \&\& c.First <= claims[i].Last/' '!overlaps(claims[j], c)' 'Loop invariant might not be preserved'
    check_mutation ports 's/port <= c.Last \&\& c.Service != service {/port <= c.Last {/' 'claims[res].Service != service'
    check_mutation order 's/rank\[e.Target\] >= rank\[e.Service\]/rank[e.Target] > rank[e.Service]/' 'Precedes(rank, edges[j])' 'Loop invariant might not be preserved'
    finish_negative
  fi

  if [[ "$negative_job" == internal/backuprule ]]; then
    check_mutation backuprule 's/^\tcase underPool:/\tcase false:/' 'underPool ==> res == SamePool'
    check_mutation backuprule 's/^\tcase zfsOnPool:/\tcase false:/' 'zfsOnPool ==> res == SamePool'
    check_mutation backuprule 's/return l == Network || l == OffPool || l == SystemDisk }/return l != Invalid }/' 'res == (l == Network || l == OffPool || l == SystemDisk)'
    check_mutation backuprule "/^func Under/,/^}/ s/ \&\& p\[len(root)\] == '\/')/)/" 'res == UnderSpec(p, root)'
    check_mutation backuprule '/^func NetworkLocation/,/^}/ s/if thisHost {/if false {/' 'thisHost ==> res == ThisHost'
    check_mutation backuprule 's/ \&\& i+3 < len(field) \&\& / \&\& i+2 < len(field) \&\& /' 'Assertion unknown might not hold' 'Precondition of call might not hold'
    finish_negative
  fi

  if [[ "$negative_job" == cmd/nas-cockpit-api ]]; then
    check_mutation main 's/rest\[1\] != "always"/false/' 'res[1] == "off" || res[1] == "on-demand" || res[1] == "always"'
    check_mutation main 's/if strings\.HasPrefix(arg, "-") && arg != "-" {/if false {/' '!strings.HasPrefix(args[j], "-") || args[j] == "-"' 'Loop invariant might not be preserved'
    check_mutation main '/^func actionArgs/,/^}/ s/if len(rest) != len(selected\.arguments) {/if len(rest) < len(selected.arguments) {/' 'len(res) == arity(name)'
    check_mutation payload 's/if len(data) > maxJSONInput {/if len(data) > maxJSONInput+1 {/' 'len(data) <= maxJSONInput' 'Assert might fail'
    check_mutation payload "s/'a' <= s\[i\] && s\[i\] <= 'f'/'a' <= s[i] \\&\\& s[i] <= 'z'/" "'a' <= s[j] && s[j] <= 'f'" 'Loop invariant might not be preserved'
    check_mutation payload '/^func parseFirstStart/,/^}/ s/hardening\.DisableDumps()/error(nil)/' 'acc(hardening.DumpsDisabled(), _)' 'Precondition of call readObject(.*) might not hold'
    check_mutation payload 's/len(p\.PlanDigest) != 64 ||/len(p.PlanDigest) > 64 ||/' 'len(p.PlanDigest) == 64' 'Assert might fail'
    check_mutation payload 's/string(raw) != "true" && string(raw) != "false"/false/' 'gRaw == "true" || gRaw == "false"'
    check_mutation main 's/^\tif uid != 0 {$/\tif false {/' 'uid == 0' 'Assert might fail'
    finish_negative
  fi

  if [[ "$negative_job" == cmd/nas-v2 ]]; then
    check_mutation cleanup '/^func closeInto/,/^}/ s/\*result, //' '*result == nil ==> old(*result) == nil'
    check_mutation exec_runner 's/if err != nil || binary\.IsRoot() {/if err != nil {/' 'd.Command[0] != "/"'
    check_mutation exec_runner '/^func (d execDescriptor) validate/,/^}/ s/if d\.WorkingDirectory != nil {/if false {/' 'syspath.CleanSpec(*d.WorkingDirectory)'
    finish_negative
  fi

  if [[ "$negative_job" == cmd/nas-setup-storage ]]; then
    check_mutation main '/^func createPool/,/^}/ { /^\tif err := target.verify(p.Devices); err != nil {$/,/^\t}$/d }' 'Permission to Checked(disks) might not suffice' 'Precondition of call .* might not hold'
    check_mutation main '/^func createPool/,/^}/ { /^\t\t\tif err := target.verify(p.Devices); err != nil {$/,/^\t\t\t}$/d }' 'Permission to Checked(disks) might not suffice' 'Precondition of call .* might not hold'
    check_mutation main 's/ || p.Ashift > 16 {/ {/' 'p.Ashift <= 16'
    check_mutation devices 's/unix.Open(disk.Path, unix.O_RDONLY|unix.O_EXCL|/unix.Open(disk.Path, unix.O_RDONLY|/' 'unix.OpenFlags(fd) ==' 'Precondition of call .* might not hold'
    check_mutation devices 's/if observed != disk {/if false {/' 'observed == disk' 'Precondition of call .* might not hold'
    check_mutation devices 's/if !writable {/if false {/' 'Assertion writable might not hold' 'Precondition of call .* might not hold'
    check_mutation main 's/n < 1 || n > limit || /n < 1 || /' 'res <= limit'
    finish_negative
  fi

  if [[ "$negative_job" == cmd/nas-zfs ]]; then
    check_mutation lifecycle 's/if stored != fingerprint {/if false {/' 'stored == fingerprint' 'Assert might fail'
    check_mutation lifecycle 's/if fingerprint != stored {/if false {/' 'fingerprint == stored' 'Assert might fail'
    check_mutation main 's/if !setuprule.ValidPool(s.Pool) || !setuprule.ValidDataset(s.Dataset, s.Pool) {/if !setuprule.ValidPool(s.Pool) {/' 'len(s.Dataset) <= 255'
    check_mutation main "s/ || s\[0\] < 'a' || s\[0\] > 'z' {/ {/" "'a' <= s[0]"
    check_mutation create '/^func (a \*app) bootstrap(/,/^}/ { /commandError(err, result)/,/^\t}$/ s/return false, err/return false, nil/ }' 'err == nil ==> created'
    check_mutation create 's/^\treturn cause$/\treturn nil/' 'cause != nil ==> err != nil'
    check_mutation main 's/^\t\tif len(args) != 1 {$/\t\tif false {/' 'Permission to args[0] might not suffice' 'Call might fail'
    check_mutation lifecycle 's/if attempt == 120 {/if attempt == 121 {/' 'attempt <= 120' 'Loop invariant might not be preserved'
    finish_negative
  fi

  if [[ "$negative_job" == internal/v2apply ]]; then
    check_mutation bundle 's/if req\.Unpublished && len(req\.Remove) > 0 {/if false {/' '!(req.Unpublished && len(req.Remove) > 0)'
    check_mutation bundle 's/if file\.Path == "" || file\.Mode != file\.Mode\.Perm() {/if file.Path == "" {/' 'file.Mode == file.Mode.Perm()'
    check_mutation bundle '/^func (e \*entry) stage/,/^}/ s/if unpublished {/if false {/' '!unpublished' 'Assert might fail'
    check_mutation bundle '/^func (e \*entry) install/,/^}/ s/SelectInstallOperation(unpublished, e\.remove)/SelectInstallOperation(unpublished, false)/' '!(unpublished && e.remove)'
    check_mutation roots 's/if clean == "\/" {/if false {/' 'res != "/"'
    check_mutation roots '/^func (r \*roots) locate/,/^}/ s/!filepath\.IsLocal(candidateRel)/false/' "relative[0] != '/'"
    check_mutation files 's/if gid < 0 {/if gid < -1 {/' '!strict || gid >= 0' 'Assert might fail'
    finish_negative
  fi

  if [[ "$negative_job" == internal/txn ]]; then
    check_mutation txn 's/return RolledBack{Status: ExitManualRecovery}$/return RolledBack{Status: primary}/' '!res.Complete ==> res.Status == ExitManualRecovery'
    check_mutation txn 's/if primary == 0 {/if false {/' 'primary == 0 ==> res.Status == ExitManualRecovery'
    check_mutation txn '/^func (c \*core) rollback/,/^}/ s/if c.commit {/if false {/' '!c.commit' 'Precondition of call .* might not hold'
    check_mutation txn 's/case root.Overlaps(stage):/case false:/' '!root.Overlaps(stage)'
    check_mutation txn 's/if v.IsRoot() {/if false {/' 'paths[j].IsClean() && !paths[j].IsRoot()' 'Loop invariant might not be preserved'
    check_mutation ops 's/^\t\t\treturn nil, err$/\t\t\treturn res, err/' 'err != nil ==> res == nil'
    check_mutation txn 's/^\tc.phase = PhaseCommitted$/\tc.phase = PhaseCommitCleanupFailed/' 'cleanup == nil ==> res.Phase() == PhaseCommitted'
    check_mutation txn 's/^\tc.phase = PhaseStopped$//' 'c.phase == PhaseStopped' 'Assert might fail'
    check_mutation txn 's/if load == "loaded" \&\& job == "" {/if load == "loaded" {/' 'job == ""' 'Assert might fail'
    check_mutation txn 's/if c.prior == priorUnknown {/if false {/' 'c.prior != priorUnknown' 'Assert might fail'
    check_mutation txn 's/if _, err := c.stopTarget(ctx); err != nil {/if false {/' 'c.stopConfirmed()' 'Assert might fail'
    finish_negative
  fi

  if [[ "$negative_job" == internal/config ]]; then
    check_mutation config 's/ || u.User != nil {/ {/' 'res.AuthentikReadyURL.Scheme == "http" && res.AuthentikReadyURL.Host != "" && res.AuthentikReadyURL.User == nil'
    check_mutation config 's/u.Scheme != "http"/u.Scheme != "https"/' 'res.AuthentikReadyURL.Scheme == "http"'
    check_mutation config "s/ || c == '\\\\'' || c == '\"' / /" 'emailByteSpec(s[j])' 'Loop invariant might not be preserved'
    check_mutation config '/^func abs/,/^}/ s/if err != nil {/if false {/' 'len(*errs) == old(len(*errs)) ==> res.IsClean()'
    finish_negative
  fi

  if [[ "$negative_job" == cmd/nas-keepass-setup ]]; then
    check_mutation main 's/n < 0 || n > 1024 {/n < 0 || n > 1025 {/' 'n <= 1024' 'Loop invariant might not be established'
    check_mutation main 's/exitMismatch = 3/exitMismatch = 4/' 'res <= 3'
    check_mutation main 's/^\tdataset := setupkp.DatasetUnknown$/\tdataset := setupkp.DatasetUnencrypted/' 'dataset == setupkp.DatasetUnencrypted ==> *datasetFlag == "unencrypted"' 'Assert might fail'
    check_mutation main 's/mode = setupkp.VerifyOnly/mode = setupkp.Create/' 'mode == setupkp.Create ==> *modeFlag == "create"' 'Assert might fail'
    check_mutation main 's/^\treturn code$/\treturn exitOK/' 'res == code'
    finish_negative
  fi

  if [[ "$negative_job" == cmd/nas-secrets ]]; then
    check_mutation main 's/^\t\treturn 0, false$/\t\treturn 1, false/' '!done ==> code == 0'
    check_mutation coordinator 's/^\/\/ @ ensures 0 <= res \&\& res <= 255$/\/\/ @ ensures false/' 'false'
    check_mutation main 's/if name == "activate-stdin" || name == "activate-stdin-report" {/if false {/' 'name == "activate-stdin" || name == "activate-stdin-report" ==> len(res) == 11'
    check_mutation main 's/"--", self, name)/"--", name, self)/' 'res[len(res)-2] == self'
    finish_negative
  fi

  if [[ "$negative_job" == cmd/nas-unlock-api ]]; then
    check_mutation policy 's/if uid != 0 {/if uid != 1 {/' 'euid == 0'
    check_mutation policy 's/allowed = map\[uint32\]bool{0: true}/allowed = map[uint32]bool{0: true, 1: true}/' 'k == 0 || k == caddy'
    finish_negative
  fi

  if [[ "$negative_job" == internal/inputrule ]]; then
    check_mutation class "s/return isFile(b) || b == '@'/return isFile(b) || b == ' '/" 'res == In(c, b)'
    check_mutation word 's/if !member(c, s\[i\]) {/if false {/' 'In(c, s[j])' 'Loop invariant might not be preserved'
    check_mutation word 's/ || s\[len(s)-len(suffix):\] != suffix {/ {/' 'BetweenSpec(s, prefix, suffix, middle)'
    check_mutation names 's/if !ok || !routerule.ValidID(service) {/if !ok {/' 'routerule.IDSpec(service)'
    check_mutation names "s/ \&\& s\[0\] != '-' \&\& !isDotName(s)/ \&\& !isDotName(s)/" "s[0] != '-' && !dotName(s)"
    check_mutation names '/^func FileName/,/^}/ s/ \&\& !isDotName(s)//' '!dotName(s)'
    check_mutation names 's/return len(s) > 1 \&\& run(s, 0, len(s), BinaryBytes)/return len(s) > 1/' 'RunSpec(s, 0, len(s), BinaryBytes)'
    check_mutation names 's/if !syspath.StartsComponent(s, i+1) {/if false {/' 'syspath.ComponentSpec(s, j+1)' 'Loop invariant might not be preserved'
    check_mutation names 's/ || !member(Alnum, s\[i+1\]) {/ {/' 'In(Alnum, s[j+1])' 'Loop invariant might not be preserved'
    check_mutation number 's/return hasDigit(s, at) \&\& runEnd/return runEnd/' 'res == exponentSpec(s, i)'
    check_mutation number 's/if !inBase(kind, s\[i\]) {/if false {/' 'baseByte(kind, s[j])' 'Loop invariant might not be preserved'
    check_mutation number "s/return s\[end\] == '-' \&\& end+1 < len(s) \&\& run/return end+1 < len(s) \&\& run/" 'res == VersionSpec(s)'
    check_mutation device 's/ || !wordIn(s, 0, slash, Alnum, FileBytes) ||/ ||/' 'CDISpec(s, slash, equals)'
    check_mutation quadlet '/^func Assigns/,/^}/ s/if (i == 0 || .*) \&\& assignsAt/if i == 0 \&\& assignsAt/' '!keyAt(s, j, key, open)' 'Loop invariant might not be preserved'
    check_mutation quadlet '/^func HasSection/,/^}/ s/if i != 0 \&\& .* {/if i != 0 {/' '!sectionAt(s, j, name)' 'Loop invariant might not be preserved'
    check_mutation quadlet '/^func skipGap/,/^}/ s/s\[n\] < 0x7f/s[n] <= 0x7f/' 'res == gapEnd(s, i)'
    check_mutation quadlet 's/if lower(s\[i+k\]) != lower(word\[k\]) {/if s[i+k] != word[k] {/' 'res == wordAt(s, i, word)'
    check_mutation compose 's/odd = !odd/odd = true/' 'dollars(s, i)%2 == 1' 'Loop invariant might not be preserved'
    check_mutation field 's/if s\[i\] < 0x20 || s\[i\] == 0x7f {/if s[i] < 0x20 {/' 'lineByte(s[j])' 'Loop invariant might not be preserved'
    check_mutation field "s/return Line(s) \&\& indexFrom(s, ':', 0) == len(s) }/return Line(s) }/" "absent(s, ':', 0, len(s))"
    check_mutation field "s/ || indexFrom(s, '@', sign+1) != len(s) ||/ ||/" 'MailSpec(s, at, dot)'
    check_mutation field 's/return len(s) > 5 \&\& .*/return len(s) > 5/' 'syspath.CleanSpec(s) && 5 < len(s)'
    check_mutation source 's/after < len(s) \&\& s\[after\] == .=. \&\& !v2policy.Contains/i == 0 \&\& after < len(s) \&\& s[after] == 0x3d \&\& !v2policy.Contains/' '!foreignAt(s, j, known)' 'Loop invariant might not be preserved'
    check_mutation source "s/s\[i\] != ':' \&\& s\[i\] != '\/' \&\& s\[i\] != '@' {/s[i] != ':' \&\& s[i] != '\/' \&\& s[i] != '@' \&\& s[i] != ' ' {/" 'imageByte(s[j])' 'Loop invariant might not be preserved'
    check_mutation source "s/if i > 0 \&\& s\[i\] == '\/' \&\& (s\[i-1\] == ':' || s\[i-1\] == '\/') {/if false {/" "s[j-1] != ':' && s[j-1] != '/'" 'Loop invariant might not be preserved'
    check_mutation source 's/ \&\& wordIn(s, 0, at, Alnum, FileBytes)$//' 'WordInSpec(s, 0, colon, Alnum, FileBytes)'
    finish_negative
  fi

  if [[ "$negative_job" == internal/v2request ]]; then
    check_mutation session 's/len(value) > 48/len(value) > 49/' 'valid ==> 1 <= len(value) && len(value) <= 48'
    check_mutation rollback 's/return claimed && persisted/return claimed/' 'allowed == (claimed && persisted)'
    check_mutation rollback 's/(state != RollbackArmed || !commandMatches)/state != RollbackArmed/' 'claimed == (recordExists ? (state == RollbackArmed && commandMatches) : fromRecoveryHook)'
    check_mutation rollback 's/ || !recordExists \&\& !fromRecoveryHook {/ {/' 'claimed == (recordExists ? (state == RollbackArmed && commandMatches) : fromRecoveryHook)'
    check_mutation publication 's/return compiled != "" && compiled == observed/return compiled != ""/' 'matches == (compiled != "" && compiled == observed)'
    check_mutation limits 's/return remaining - 1, NodeAccepted/return remaining, NodeAccepted/' 'decision == NodeAccepted ==> next == remaining-1'
    check_mutation limits 's/case remaining <= 0:/case remaining == 0:/' '(decision == NodesExceeded) == (depth <= MaxYAMLDepth && remaining <= 0)'
    check_mutation cockpit 's/^\([[:space:]]*r.AuthMode == "identity"\) && r.Capability == "admin"$/\1/' 'permitted == (r.Service == "cockpit"'
    check_mutation cockpit '/^func CockpitRootGrant/,/^}/ s/application.cockpit.admin/application.cockpit.access/' 'root == (group == "application.cockpit.admin")'
    check_mutation firewall "s/|| name\[2\] != '2'//" "owned ==> len(name) == 16"
    check_mutation blueprint "s/|| slug\[2\] != '-'//" "owned ==> 4 <= len(slug)"
    check_mutation blueprint '/^func SafeBlueprintRune/,/^}/ s/ch > 159/ch > 158/' 'safe == (ch >= 32'
    check_mutation directive '/^func SafeDirectiveValue/,/^}/ s/return true/return false/' 'value[i] != 13) ==> safe'
    check_mutation directive '/^func SafeSandboxMount/,/^}/ s/if path == "\/" {/if false {/' 'safe == (path != "/"'
    check_mutation directive "/^func SafeSandboxMount/,/^}/ s/if path\[i\] == ':' {/if false {/" "path[j] != ':'" 'Loop invariant might not be preserved'
    check_mutation placeholder 's/if len(value)-i < len(RequestPlaceholder) || value\[i:i+len(RequestPlaceholder)\] != RequestPlaceholder {/if false {/' 'RequestPlaceholderAt(value, j)' 'Loop invariant might not be preserved'
    check_mutation systemd "s/ || value\[0\] == '-'//" "allowed ==> len(value) >= 1 && value[0] != '-'"
    check_mutation install 's/return LinkNewProjection/return RenameProjection/' 'unpublished && !remove ==> operation == LinkNewProjection'
    check_mutation unit "s/case c == '%' || /case /" 'unitText(value, i, exec)' 'Loop invariant might not be preserved'
    check_mutation unit "s/ || c == '\$' \&\& exec:/:/" 'unitText(value, i, exec)' 'Loop invariant might not be preserved'
    check_mutation unit "/^func QuoteUnit/,/^}/ s/case c == '\"':/case false:/" 'unitText(value, i, exec)' 'Loop invariant might not be preserved'
    check_mutation caddy "/^func QuoteCaddy/,/^}/ s/if c == '\"' \&\& mark == '\"' {/if false {/" 'caddyText(value, i, mark)' 'Loop invariant might not be preserved'
    check_mutation caddy "/^func QuoteCaddy/,/^}/ s/if holds(value, '\`') {/if false {/" 'plainFor(v[j], mark)' 'Precondition of call .* might not hold'
    check_mutation caddy "s/^\(\treturn '!' <= c.*\) \&\& c != '#'/\1/" 'ok == (33 <= c'
    check_mutation caddy 's/if len(name) == 0 || !headerAlnum(name\[0\]) {/if len(name) == 0 {/' 'safe == (len(name) > 0'
    check_mutation authority "s/ || name\[0\] < 'a'//" "allowed ==> 'a' <= name[0]"
    check_mutation authority "s/ && ch != '-' {/ \&\& ch != '-' \&\& ch != '\/' {/" "name[j] == '-'" 'Loop invariant might not be preserved'
    finish_negative
  fi

  printf 'gobra-check: no negative controls for %s\n' "$negative_job" >&2
  exit 2
fi
exit "$failed"
