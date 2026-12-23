# Shared implementation for the parallel CI qualification branches.
# This file is invoked explicitly with `bash`; it is intentionally not a shipped executable.
# shellcheck shell=bash

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit

section=${1:-}
if [[ -z "$section" ]]; then
  printf 'usage: bash scripts/ci-qualification.sh <shared|static-code|static-shell|static-nix|gobra|unit|cockpit>\n' >&2
  exit 2
fi

mkdir -p ci-logs
: > "ci-logs/${section}-results.tsv"
export CI_LOG_DIR=ci-logs
export CI_RESULTS_FILE="ci-logs/${section}-results.tsv"
# shellcheck source=.github/ci-checks.sh
source .github/ci-checks.sh
failed=0

case "$section" in
  shared)
    ci_run shared preflight "Source-only repository preflight" env \
      NAS_PREFLIGHT_SKIP_TESTS=1 \
      NAS_PREFLIGHT_SKIP_COCKPIT_BUNDLE=1 \
      NAS_PREFLIGHT_SKIP_TOOLING=1 \
      NAS_PREFLIGHT_SKIP_NIX=1 \
      ./scripts/preflight.sh || {
        failed=1
        # Preflight stops at its first failure. Collect independent source
        # diagnostics only on that failure path, not after a successful run.
        ci_run shared python-syntax "Python syntax inventory" \
          ./scripts/validate-python-syntax.py || failed=1
        # shellcheck disable=SC2317,SC2329
        check_shell_syntax() {
          local rc=0 script
          while IFS= read -r -d '' script; do
            bash -n "$script" || rc=1
          done < <(find scripts tests/vm -type f -name '*.sh' -print0)
          return "$rc"
        }
        ci_run shared shell-syntax "Shell syntax" check_shell_syntax || failed=1
      }
    ci_run shared ci-shell-syntax "CI helper shell syntax" \
      bash -n .github/ci-checks.sh || failed=1
    ;;

  static-code)
    # Keep the normal formatting check authoritative, but when it fails also
    # retain the exact Ruff-formatted files/patch in the existing failure-log
    # artifact. This makes formatter drift directly repairable without adding
    # another workflow or weakening the formatting gate.
    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    check_ruff_format() {
      local rc=0
      local -a formatted=()
      nix develop .#test -c ruff format --check services tests scripts || rc=$?
      if ((rc == 0)); then
        return 0
      fi
      nix develop .#test -c ruff format services tests scripts
      git diff -- services tests scripts > ci-logs/ruff-format.patch
      mapfile -t formatted < <(
        git diff --name-only --diff-filter=AM -- services tests scripts \
          | grep -E '\.py$' || true
      )
      if ((${#formatted[@]} > 0)); then
        tar -cf ci-logs/ruff-formatted.tar "${formatted[@]}"
      fi
      return "$rc"
    }

    ci_run static-code ruff-check "Python lint" \
      nix develop .#test -c ruff check services tests scripts || failed=1
    ci_run static-code ruff-format "Python formatting" \
      check_ruff_format || failed=1
    ci_run static-code pyright "Python types" \
      nix develop .#test -c pyright --project pyproject.toml || failed=1
    ci_run static-code go-static "Go vet, staticcheck, gosec and exhaustive" \
      nix develop .#test -c ./scripts/go-check.sh --static-only || failed=1
    ci_run static-code go-v2-race "Go race detector for the concurrent packages" \
      nix develop .#test -c env CGO_ENABLED=1 go -C go test -race -count=2 \
      ./cmd/nas-v2 ./internal/v2apply ./internal/v2spec ./internal/unlockapi \
      ./internal/cockpitapi ./internal/oplock ./internal/nassecrets || failed=1
    # Ordinary `go test` runs every fuzz target on its seed corpus only, so a
    # short bounded engine search per target is the per-commit randomized
    # qualification for the Go implementations that replaced the retired Python
    # property suites.
    ci_run static-code go-fuzz "Go fuzz engine searches" \
      nix develop .#test -c ./scripts/go-fuzz-check.sh || failed=1
    ci_run static-code semgrep "Semgrep local rules" \
      nix develop .#test -c semgrep --config .semgrep.yml --error \
      scripts cockpit/src setup/first-run-wizard/src web || failed=1
    ci_run static-code bandit "Bandit" \
      nix develop .#test -c bandit -q -c .bandit -r scripts -ll -ii || failed=1
    ci_run static-code prettier "JavaScript formatting" \
      nix develop .#test -c prettier --check \
      "cockpit/src/**/*.{js,jsx,scss}" "cockpit/e2e/*.mjs" \
      "tests/js/*.mjs" prettier.config.mjs || failed=1
    ;;

  static-shell)
    ci_run static-shell bats "Bats shell suites" \
      nix develop .#test -c bats tests/bats || failed=1
    ci_run static-shell shellcheck "ShellCheck" \
      nix develop .#test -c shellcheck -x \
      .github/ci-checks.sh scripts/*.sh scripts/lib/*.sh scripts/gobra-controls/*/*.sh tests/vm/*.sh || failed=1
    ci_run static-shell actionlint "GitHub Actions lint" \
      nix develop .#test -c actionlint || failed=1
    ;;

  static-nix)
    ci_run static-nix nix-matrix "Nix configuration matrix" \
      ./scripts/nix-config-matrix.sh || failed=1
    ;;

  gobra)
    # Every Go package with a gobra.json must verify, and every deliberate
    # violation must be rejected. Shards derive their work from the tree, so a
    # new package cannot be left out of CI.
    shard=${GOBRA_SHARD:-0/1}
    ci_run gobra "shard-${shard/\//-of-}" "Gobra proofs and negative controls, shard $shard" \
      env NAS_GOBRA_RUNTIME=docker ./scripts/gobra-check.sh --shard "$shard" || failed=1
    ;;

  unit)
    # KeePass black-box suites must not skip for lack of a Go toolchain.
    export NAS_REQUIRE_GO_BINARIES=1
    # The black-box suites write coverage counters for the floors below.
    blackbox_counters="$(mktemp -d)"
    ci_run unit fast-python "Fast Python unit tests" \
      nix develop .#test -c env GOCOVERDIR="$blackbox_counters" ./scripts/run-unit-tests.py \
      --quiet --jobs 4 --group fast || failed=1

    ci_run unit go-coverage "Go unit and black-box coverage floor" \
      nix develop .#test -c python3 scripts/go-coverage.py --blackbox "$blackbox_counters" || failed=1

    for contract in \
      test_maintainer_release.py \
      test_contract_tooling.py
    do
      slug=${contract%.py}
      ci_run unit "$slug" "Maintainer contract: $contract" \
        nix develop .#test -c ./scripts/run-unit-tests.py \
        --jobs 1 --pattern "$contract" || failed=1
    done
    ;;

  cockpit)
    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    check_cockpit_js_syntax() {
      local rc=0 script
      for script in cockpit/src/*.js; do
        node --check "$script" || rc=1
      done
      return "$rc"
    }
    ci_run cockpit js-syntax "Cockpit JavaScript syntax" \
      check_cockpit_js_syntax || failed=1
    ci_run cockpit source-contract "Cockpit source renderer contract" \
      node cockpit/build.js --check-source || failed=1
    ci_run cockpit unit-tests "Cockpit unit tests" \
      node --test tests/js/*.test.mjs || failed=1
    ci_run cockpit npm-audit "Fresh npm vulnerability audit" \
      npm --prefix cockpit audit --audit-level=high || failed=1
    ci_run cockpit build "Production Cockpit bundle" \
      npm --prefix cockpit run build || failed=1
    ci_run cockpit build-check "Production Cockpit bundle verification" \
      node cockpit/build.js --check || failed=1
    # The first-run wizard carries the same source-bound stale/tampered-output
    # contract through the shared frontend integrity helper. Check mode never
    # rewrites output; a source change without a rebuild fails below.
    ci_run cockpit wizard-source-contract "Wizard source renderer contract" \
      node setup/first-run-wizard/build.js --check-source || failed=1
    ci_run cockpit wizard-npm-audit "Fresh wizard npm vulnerability audit" \
      npm --prefix setup/first-run-wizard audit --audit-level=high || failed=1
    ci_run cockpit wizard-build "Production wizard bundle" \
      npm --prefix setup/first-run-wizard run build || failed=1
    ci_run cockpit wizard-build-check "Production wizard bundle verification" \
      node setup/first-run-wizard/build.js --check || failed=1
    ;;

  *)
    printf 'unknown CI qualification section: %s\n' "$section" >&2
    exit 2
    ;;
esac

exit "$failed"
