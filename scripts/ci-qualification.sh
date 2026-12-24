# The checks of one CI job. Every check of a section runs, and the job fails
# once at the end, so one attempt reports every problem.
# shellcheck shell=bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

section=${1:-}
mkdir -p ci-logs
failed=()

# check NAME COMMAND [ARGUMENT...]
check() {
  local name=$1 log="ci-logs/$1.log" start=$SECONDS status=0
  shift
  printf '::group::%s\n' "$name"
  "$@" 2>&1 | tee "$log" || status=$?
  printf '::endgroup::\n%s: exit %d after %ds\n' "$name" "$status" "$((SECONDS - start))"
  ((status == 0)) || failed+=("$name")
}

# check, with the pinned tools of the test shell
nix_check() {
  local name=$1
  shift
  check "$name" nix develop .#test -c "$@"
}

case "$section" in
  source)
    check preflight env NAS_PREFLIGHT_SKIP_TESTS=1 NAS_PREFLIGHT_SKIP_TOOLING=1 NAS_PREFLIGHT_SKIP_NIX=1 \
      ./scripts/preflight.sh
    nix_check bats bats tests/bats
    nix_check shellcheck shellcheck -x \
      scripts/*.sh scripts/lib/*.sh scripts/gobra-controls/*/*.sh tests/vm/*.sh
    nix_check actionlint actionlint
    ;;
  code)
    nix_check ruff ruff check tests scripts
    nix_check ruff-format ruff format --diff tests scripts
    nix_check pyright pyright --project pyproject.toml
    nix_check go-static ./scripts/go-check.sh --static-only
    nix_check go-race env CGO_ENABLED=1 go -C go test -race -count=2 \
      ./cmd/nas-v2 ./internal/appbackup ./internal/apply ./internal/control ./internal/editor \
      ./internal/firewalld ./internal/guard ./internal/history ./internal/nativetool \
      ./internal/projection ./internal/reconcile ./internal/rootedfs ./internal/appspec \
      ./internal/unlockapi ./internal/cockpitapi ./internal/oplock ./internal/nassecrets
    nix_check go-fuzz ./scripts/go-fuzz-check.sh
    nix_check semgrep semgrep --config .semgrep.yml --error scripts cockpit/src setup/first-run-wizard/src web
    nix_check bandit bandit -q -c .bandit -r scripts -ll -ii
    nix_check prettier prettier --check \
      "cockpit/src/**/*.{js,jsx,scss}" "cockpit/e2e/*.mjs" "tests/js/*.mjs" prettier.config.mjs
    ;;
  nix)
    check nix-matrix ./scripts/nix-config-matrix.sh
    ;;
  gobra)
    # The shards divide every package with a gobra.json and its negative
    # controls, so a new package cannot be left out.
    check "gobra-shard-${GOBRA_SHARD/\//-of-}" \
      env NAS_GOBRA_RUNTIME=docker ./scripts/gobra-check.sh --shard "$GOBRA_SHARD"
    if [[ -s "${NAS_GOBRA_REPORT:-}" ]]; then
      {
        printf '### Gobra shard %s\n\n' "$GOBRA_SHARD"
        printf '| Unit | Result | Seconds | Proved | Inputs |\n|---|---|---|---|---|\n'
        awk -F '\t' '{ printf "| %s %s | %s | %s | %s | `%.12s` |\n", $1, $2, $3, $4, $6, $5 }' "$NAS_GOBRA_REPORT"
      } >>"${GITHUB_STEP_SUMMARY:-/dev/stderr}"
    fi
    ;;
  unit)
    # The black-box suites need the Go toolchain and count for the coverage floors.
    export NAS_REQUIRE_GO_BINARIES=1
    counters="$(mktemp -d)"
    nix_check python-tests env GOCOVERDIR="$counters" ./scripts/run-unit-tests.py --quiet
    nix_check go-coverage python3 scripts/go-coverage.py --blackbox "$counters"
    ;;
  frontend)
    check javascript-tests node --test tests/js/*.test.mjs
    for directory in cockpit setup/first-run-wizard; do
      name=${directory##*/}
      check "$name-audit" npm --prefix "$directory" audit --audit-level=high
      check "$name-build" npm --prefix "$directory" run build
      # Commit the output of `npm run build` together with a source change.
      # shellcheck disable=SC2016
      check "$name-committed" bash -c \
        'changed="$(git status --porcelain -- "$1")" && printf "%s\n" "$changed" && [[ -z "$changed" ]]' _ "$directory/dist"
    done
    ;;
  *)
    printf 'usage: bash scripts/ci-qualification.sh source|code|nix|unit|gobra|frontend\n' >&2
    exit 2
    ;;
esac

for name in ${failed[@]+"${failed[@]}"}; do
  printf '::error title=%s::The check failed. Its log is above and in the artifact.\n' "$name"
  {
    printf '### %s failed\n\n```text\n' "$name"
    tail -n 60 "ci-logs/$name.log"
    printf '```\n'
  } >>"${GITHUB_STEP_SUMMARY:-/dev/stderr}"
done
((${#failed[@]} == 0))
