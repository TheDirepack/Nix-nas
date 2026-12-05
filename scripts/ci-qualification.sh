# Shared implementation for the parallel CI qualification branches.
# This file is invoked explicitly with `bash`; it is intentionally not a shipped executable.
# shellcheck shell=bash

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit

section=${1:-}
if [[ -z "$section" ]]; then
  printf 'usage: bash scripts/ci-qualification.sh <shared|static-code|static-shell|static-nix|unit|security|nonroot|cockpit>\n' >&2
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
      ./scripts/preflight.sh || failed=1
    ci_run shared python-syntax "Python syntax inventory" \
      ./scripts/validate-python-syntax.py || failed=1
    ci_run shared test-inventory "Test inventory contract" \
      nix develop .#test -c python3 scripts/validate-test-inventory.py || failed=1

    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    check_shell_syntax() {
      local rc=0 script
      while IFS= read -r -d '' script; do
        bash -n "$script" || rc=1
      done < <(find scripts tests/vm -type f -name '*.sh' -print0)
      bash -n .github/ci-checks.sh || rc=1
      return "$rc"
    }
    ci_run shared shell-syntax "Shell syntax" check_shell_syntax || failed=1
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
    ci_run static-code go-static "Go vet, staticcheck, gosec, exhaustive and unit tests" \
      nix develop .#test -c ./scripts/go-check.sh || failed=1
    ci_run static-code gobra-v2 "Gobra verification and negative controls for V2 request guards" \
      env NAS_GOBRA_RUNTIME=docker ./scripts/gobra-check.sh --check-negative || failed=1
    ci_run static-code gobra-hardening "Gobra verification and negative controls for process hardening" \
      env NAS_GOBRA_RUNTIME=docker ./scripts/gobra-check.sh --check-negative internal/hardening || failed=1
    ci_run static-code gobra-lineio "Gobra verification and negative controls for bounded stdin" \
      env NAS_GOBRA_RUNTIME=docker ./scripts/gobra-check.sh --check-negative internal/lineio || failed=1
    ci_run static-code go-v2-race "Go race detector for V2 reconciliation and policy" \
      nix develop .#test -c env CGO_ENABLED=1 go -C go test -race -count=2 \
      ./cmd/nas-v2 ./internal/v2apply ./internal/v2spec || failed=1
    ci_run static-code go-v2-yaml-fuzz "Fuzz V2 YAML decoding" \
      nix develop .#test -c go -C go test ./internal/v2spec \
      -run '^ "JavaScript formatting" \
      nix develop .#test -c prettier --check \
      "cockpit/src/**/*.{js,jsx,scss}" "cockpit/e2e/*.mjs" \
      "tests/js/*.mjs" prettier.config.mjs || failed=1
    ;;

  static-shell)
    # GitHub documents concurrency.queue=max, but actionlint 1.7.12 predates
    # that key. Lint CI normally and suppress only that exact known false
    # positive for the release workflow; every other actionlint diagnostic is
    # still fatal.
    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    check_actionlint() {
      local rc=0
      nix develop .#test -c actionlint .github/workflows/ci.yml || rc=1
      nix develop .#test -c actionlint \
        -ignore 'unexpected key "queue" for "concurrency" section' \
        .github/workflows/release.yml || rc=1
      return "$rc"
    }

    ci_run static-shell bats "Bats shell suites" \
      nix develop .#test -c bats tests/bats || failed=1
    ci_run static-shell shellcheck "ShellCheck" \
      nix develop .#test -c shellcheck -x \
      .github/ci-checks.sh scripts/*.sh scripts/lib/*.sh tests/vm/*.sh || failed=1
    ci_run static-shell actionlint "GitHub Actions lint" \
      check_actionlint || failed=1
    ;;

  static-nix)
    ci_run static-nix nix-matrix "Nix configuration matrix" \
      ./scripts/nix-config-matrix.sh || failed=1
    ci_run static-nix reference-eval "Reference configuration evaluation" \
      ./scripts/evaluate-reference-configurations.sh || failed=1
    ;;

  unit)
    # KeePass black-box suites must not skip for lack of a Go toolchain.
    export NAS_REQUIRE_GO_BINARIES=1
    ci_run unit fast-python "Fast Python unit tests" \
      nix develop .#test -c ./scripts/run-unit-tests.py \
      --coverage coverage.json --quiet --jobs 4 --group fast || failed=1

    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    check_coverage_floor() {
      if [[ ! -s coverage.json ]]; then
        echo "coverage.json was not produced by the fast unit suite"
        return 2
      fi
      nix develop .#test -c python3 scripts/check-coverage.py \
        coverage.json
    }
    ci_run unit coverage-floor "Coverage floor" check_coverage_floor || failed=1
    ci_run unit go-coverage "Go unit and black-box coverage floor" \
      nix develop .#test -c python3 scripts/go-coverage.py || failed=1

    for contract in \
      test_maintainer_core.py \
      test_maintainer_matrix.py \
      test_maintainer_release.py \
      test_contract_tooling.py
    do
      slug=${contract%.py}
      ci_run unit "$slug" "Maintainer contract: $contract" \
        nix develop .#test -c ./scripts/run-unit-tests.py \
        --jobs 1 --pattern "$contract" || failed=1
    done
    ;;

  security)
    ci_run security regressions "Deterministic security regression suite" \
      nix develop .#test -c ./scripts/run-security-tests.py || failed=1
    ci_run security semgrep "Semgrep local rules" \
      nix develop .#test -c semgrep --config .semgrep.yml --error \
      services scripts cockpit/src web || failed=1
    ci_run security bandit "Bandit privileged runtime scan" \
      nix develop .#test -c bandit -q -c .bandit -r services scripts -ll -ii || failed=1
    ci_run security caddy "Caddy generator validation" \
      nix develop .#test -c python3 -m unittest \
      tests.test_v2_caddy tests.test_v2_caddy_validate -v || failed=1
    ;;

  nonroot)
    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    run_nonroot_suite() {
      local nix_bin
      : "${GITHUB_WORKSPACE:?GitHub workspace is required}"
      nix_bin=$(command -v nix)
      sudo useradd --create-home --shell /bin/bash nas-ci
      sudo install -d -o nas-ci -g nas-ci /home/nas-ci/worktree
      sudo cp -a "$GITHUB_WORKSPACE/." /home/nas-ci/worktree/
      sudo chown -R nas-ci:nas-ci /home/nas-ci/worktree
      sudo -u nas-ci env HOME=/home/nas-ci TMPDIR=/tmp \
        bash -c "cd /home/nas-ci/worktree && exec \"$nix_bin\" develop .#test -c ./scripts/run-unit-tests.py --jobs 4 --group fast"
    }
    ci_run nonroot fast-suite "Run the fast suite without root-owned state" \
      run_nonroot_suite || failed=1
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
    ci_run cockpit jsx "Cockpit JSX validation" \
      node scripts/validate-cockpit-jsx.cjs || failed=1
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
 -fuzz '^FuzzDesiredDocument "JavaScript formatting" \
      nix develop .#test -c prettier --check \
      "cockpit/src/**/*.{js,jsx,scss}" "cockpit/e2e/*.mjs" \
      "tests/js/*.mjs" prettier.config.mjs || failed=1
    ;;

  static-shell)
    # GitHub documents concurrency.queue=max, but actionlint 1.7.12 predates
    # that key. Lint CI normally and suppress only that exact known false
    # positive for the release workflow; every other actionlint diagnostic is
    # still fatal.
    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    check_actionlint() {
      local rc=0
      nix develop .#test -c actionlint .github/workflows/ci.yml || rc=1
      nix develop .#test -c actionlint \
        -ignore 'unexpected key "queue" for "concurrency" section' \
        .github/workflows/release.yml || rc=1
      return "$rc"
    }

    ci_run static-shell bats "Bats shell suites" \
      nix develop .#test -c bats tests/bats || failed=1
    ci_run static-shell shellcheck "ShellCheck" \
      nix develop .#test -c shellcheck -x \
      .github/ci-checks.sh scripts/*.sh scripts/lib/*.sh tests/vm/*.sh || failed=1
    ci_run static-shell actionlint "GitHub Actions lint" \
      check_actionlint || failed=1
    ;;

  static-nix)
    ci_run static-nix nix-matrix "Nix configuration matrix" \
      ./scripts/nix-config-matrix.sh || failed=1
    ci_run static-nix reference-eval "Reference configuration evaluation" \
      ./scripts/evaluate-reference-configurations.sh || failed=1
    ;;

  unit)
    # KeePass black-box suites must not skip for lack of a Go toolchain.
    export NAS_REQUIRE_GO_BINARIES=1
    ci_run unit fast-python "Fast Python unit tests" \
      nix develop .#test -c ./scripts/run-unit-tests.py \
      --coverage coverage.json --quiet --jobs 4 --group fast || failed=1

    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    check_coverage_floor() {
      if [[ ! -s coverage.json ]]; then
        echo "coverage.json was not produced by the fast unit suite"
        return 2
      fi
      nix develop .#test -c python3 scripts/check-coverage.py \
        coverage.json
    }
    ci_run unit coverage-floor "Coverage floor" check_coverage_floor || failed=1
    ci_run unit go-coverage "Go unit and black-box coverage floor" \
      nix develop .#test -c python3 scripts/go-coverage.py || failed=1

    for contract in \
      test_maintainer_core.py \
      test_maintainer_matrix.py \
      test_maintainer_release.py \
      test_contract_tooling.py
    do
      slug=${contract%.py}
      ci_run unit "$slug" "Maintainer contract: $contract" \
        nix develop .#test -c ./scripts/run-unit-tests.py \
        --jobs 1 --pattern "$contract" || failed=1
    done
    ;;

  security)
    ci_run security regressions "Deterministic security regression suite" \
      nix develop .#test -c ./scripts/run-security-tests.py || failed=1
    ci_run security semgrep "Semgrep local rules" \
      nix develop .#test -c semgrep --config .semgrep.yml --error \
      services scripts cockpit/src web || failed=1
    ci_run security bandit "Bandit privileged runtime scan" \
      nix develop .#test -c bandit -q -c .bandit -r services scripts -ll -ii || failed=1
    ci_run security caddy "Caddy generator validation" \
      nix develop .#test -c python3 -m unittest \
      tests.test_v2_caddy tests.test_v2_caddy_validate -v || failed=1
    ;;

  nonroot)
    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    run_nonroot_suite() {
      local nix_bin
      : "${GITHUB_WORKSPACE:?GitHub workspace is required}"
      nix_bin=$(command -v nix)
      sudo useradd --create-home --shell /bin/bash nas-ci
      sudo install -d -o nas-ci -g nas-ci /home/nas-ci/worktree
      sudo cp -a "$GITHUB_WORKSPACE/." /home/nas-ci/worktree/
      sudo chown -R nas-ci:nas-ci /home/nas-ci/worktree
      sudo -u nas-ci env HOME=/home/nas-ci TMPDIR=/tmp \
        bash -c "cd /home/nas-ci/worktree && exec \"$nix_bin\" develop .#test -c ./scripts/run-unit-tests.py --jobs 4 --group fast"
    }
    ci_run nonroot fast-suite "Run the fast suite without root-owned state" \
      run_nonroot_suite || failed=1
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
    ci_run cockpit jsx "Cockpit JSX validation" \
      node scripts/validate-cockpit-jsx.cjs || failed=1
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
 -fuzztime 15s -parallel 2 || failed=1
    ci_run static-code prettier "JavaScript formatting" \
      nix develop .#test -c prettier --check \
      "cockpit/src/**/*.{js,jsx,scss}" "cockpit/e2e/*.mjs" \
      "tests/js/*.mjs" prettier.config.mjs || failed=1
    ;;

  static-shell)
    # GitHub documents concurrency.queue=max, but actionlint 1.7.12 predates
    # that key. Lint CI normally and suppress only that exact known false
    # positive for the release workflow; every other actionlint diagnostic is
    # still fatal.
    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    check_actionlint() {
      local rc=0
      nix develop .#test -c actionlint .github/workflows/ci.yml || rc=1
      nix develop .#test -c actionlint \
        -ignore 'unexpected key "queue" for "concurrency" section' \
        .github/workflows/release.yml || rc=1
      return "$rc"
    }

    ci_run static-shell bats "Bats shell suites" \
      nix develop .#test -c bats tests/bats || failed=1
    ci_run static-shell shellcheck "ShellCheck" \
      nix develop .#test -c shellcheck -x \
      .github/ci-checks.sh scripts/*.sh scripts/lib/*.sh tests/vm/*.sh || failed=1
    ci_run static-shell actionlint "GitHub Actions lint" \
      check_actionlint || failed=1
    ;;

  static-nix)
    ci_run static-nix nix-matrix "Nix configuration matrix" \
      ./scripts/nix-config-matrix.sh || failed=1
    ci_run static-nix reference-eval "Reference configuration evaluation" \
      ./scripts/evaluate-reference-configurations.sh || failed=1
    ;;

  unit)
    # KeePass black-box suites must not skip for lack of a Go toolchain.
    export NAS_REQUIRE_GO_BINARIES=1
    ci_run unit fast-python "Fast Python unit tests" \
      nix develop .#test -c ./scripts/run-unit-tests.py \
      --coverage coverage.json --quiet --jobs 4 --group fast || failed=1

    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    check_coverage_floor() {
      if [[ ! -s coverage.json ]]; then
        echo "coverage.json was not produced by the fast unit suite"
        return 2
      fi
      nix develop .#test -c python3 scripts/check-coverage.py \
        coverage.json
    }
    ci_run unit coverage-floor "Coverage floor" check_coverage_floor || failed=1
    ci_run unit go-coverage "Go unit and black-box coverage floor" \
      nix develop .#test -c python3 scripts/go-coverage.py || failed=1

    for contract in \
      test_maintainer_core.py \
      test_maintainer_matrix.py \
      test_maintainer_release.py \
      test_contract_tooling.py
    do
      slug=${contract%.py}
      ci_run unit "$slug" "Maintainer contract: $contract" \
        nix develop .#test -c ./scripts/run-unit-tests.py \
        --jobs 1 --pattern "$contract" || failed=1
    done
    ;;

  security)
    ci_run security regressions "Deterministic security regression suite" \
      nix develop .#test -c ./scripts/run-security-tests.py || failed=1
    ci_run security semgrep "Semgrep local rules" \
      nix develop .#test -c semgrep --config .semgrep.yml --error \
      services scripts cockpit/src web || failed=1
    ci_run security bandit "Bandit privileged runtime scan" \
      nix develop .#test -c bandit -q -c .bandit -r services scripts -ll -ii || failed=1
    ci_run security caddy "Caddy generator validation" \
      nix develop .#test -c python3 -m unittest \
      tests.test_v2_caddy tests.test_v2_caddy_validate -v || failed=1
    ;;

  nonroot)
    # Invoked indirectly through ci_run, so ShellCheck cannot prove reachability.
    # shellcheck disable=SC2317,SC2329
    run_nonroot_suite() {
      local nix_bin
      : "${GITHUB_WORKSPACE:?GitHub workspace is required}"
      nix_bin=$(command -v nix)
      sudo useradd --create-home --shell /bin/bash nas-ci
      sudo install -d -o nas-ci -g nas-ci /home/nas-ci/worktree
      sudo cp -a "$GITHUB_WORKSPACE/." /home/nas-ci/worktree/
      sudo chown -R nas-ci:nas-ci /home/nas-ci/worktree
      sudo -u nas-ci env HOME=/home/nas-ci TMPDIR=/tmp \
        bash -c "cd /home/nas-ci/worktree && exec \"$nix_bin\" develop .#test -c ./scripts/run-unit-tests.py --jobs 4 --group fast"
    }
    ci_run nonroot fast-suite "Run the fast suite without root-owned state" \
      run_nonroot_suite || failed=1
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
    ci_run cockpit jsx "Cockpit JSX validation" \
      node scripts/validate-cockpit-jsx.cjs || failed=1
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
