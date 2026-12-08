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
  case "$negative_job" in
    internal/v2request|internal/hardening|internal/lineio|internal/syspath|internal/hostfs) ;;
    *) printf 'gobra-check: no negative controls for %s\n' "$negative_job" >&2; exit 2 ;;
  esac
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

verify_job() (
  cd -- "$1" || exit
  # The image entrypoint resolves gobra.jar relative to /gobra; config mode
  # resolves project_root against the working directory, so run from /src.
  "$runtime" run --rm --network=none -w /src -v "$PWD:/src:ro" \
    --entrypoint java "$image" -Xss128m -jar /gobra/gobra.jar \
    --config "/src/$2"
)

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
  mkdir -p "$source_root/internal"
  cp -R "$fixture_root/baseline" "$source_root/$negative_job"
  cp -R gobra-mod.json go.mod go.sum verification "$source_root/"
  if [[ "$negative_job" == internal/lineio ]]; then
    cp -R internal/{hardening,secret} "$source_root/internal/"
  fi
  if [[ "$negative_job" == internal/hostfs ]]; then
    cp -R internal/syspath "$source_root/internal/"
  fi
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

if ((check_negative && !failed)); then
  declare -A checked_sources=()
  check_mutation() {
    local source="$1" edit="$2" assertion="$3" kind="${4:-Postcondition might not hold}"
    local log="$fixture_root/$1.log"
    local original="$fixture_root/baseline/$source.go" candidate="$source_root/$negative_job/$source.go"
    sed "$edit" "$original" >"$candidate"
    printf '== gobra: deliberate violation in %s.go\n' "$source"
    if cmp -s "$original" "$candidate"; then
      printf 'gobra-check: mutation matched no code in %s.go\n' "$source" >&2
      failed=1
      return
    fi
    if verify_job "$source_root" "$negative_job" >"$log" 2>&1; then
      printf 'gobra-check: verifier unexpectedly accepted the mutation in %s.go\n' "$source" >&2
      failed=1
    fi
    cat "$log"
    if ! grep -Eq "/${source}\.go:[0-9]+:[0-9]+> $kind" "$log" ||
      ! grep -Fq "$assertion" "$log" ||
      ! grep -Eq 'Gobra found 1 errors?\.' "$log"; then
      printf 'gobra-check: expected only the targeted error in %s.go\n' "$source" >&2
      failed=1
    fi
    checked_sources["$source"]=1
    cp "$original" "$candidate"
  }

  if [[ "$negative_job" == internal/hardening ]]; then
    check_mutation process 's/unix.Rlimit{}/unix.Rlimit{Cur: 1}/' 'CoreLimitZero' 'Fold might fail'
    check_mutation process 's/PR_SET_DUMPABLE, 0/PR_SET_DUMPABLE, 1/' 'ProcessNotDumpable' 'Fold might fail'
    exit "$failed"
  fi

  if [[ "$negative_job" == internal/lineio ]]; then
    check_mutation lineio 's/return ErrExtraInput/return nil/' '(res == nil) == errors.Is(err, eof)'
    check_mutation lineio 's/len(out) == 0 ||/len(out) < 0 ||/' 'err == nil ==> 1 <= len(res) && len(res) <= 256'
    exit "$failed"
  fi

  if [[ "$negative_job" == internal/syspath ]]; then
    check_mutation syspath 's/if !strings\.HasPrefix(s, "\/")/if false/' 'res.IsRooted()'
    check_mutation syspath 's/if part == "\.\."/if part == "..."/' 'strings.SplitSpec(s, "/")[j] != ".."' 'Loop invariant might not be preserved'
    check_mutation syspath 's/s == "\.\."/s == "..."/' 'res.String() != ".."'
    check_mutation syspath 's/ || strings\.HasPrefix(s, "-")//' '!strings.HasPrefix(s, "-")'
    check_mutation syspath 's/ || !strings\.HasSuffix(s, "\.target")//' 'strings.HasSuffix(s, ".target")'
    check_mutation syspath 's/strings\.HasPrefix(b\.p, a\.p+"\/")/false/' 'a.Overlaps(b) == b.Overlaps(a)'
    exit "$failed"
  fi

  if [[ "$negative_job" == internal/hostfs ]]; then
    check_mutation hostfs 's/child, err := unix\.Openat(fd, part, directoryFlags, 0)/child, err := unix.Openat(fd, part, unix.O_PATH, 0)/' 'unix.OpenFlags(fd) == directoryFlags' 'Loop invariant might not be preserved'
    check_mutation hostfs '/^func openParent/,/^func / s/p\.IsZero() || p\.IsRoot()/p.IsZero()/' '!p.IsRoot()'
    check_mutation hostfs 's/return move(src, dst, nil)/return nil/' 'unix.NonReplacing()'
    check_mutation hostfs 's/if initial\.Mode&unix\.S_IFMT != unix\.S_IFREG/if false/' 'initial.Mode&unix.S_IFMT == unix.S_IFREG' 'Assert might fail'
    exit "$failed"
  fi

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
