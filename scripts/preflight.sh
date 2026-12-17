#!/usr/bin/env bash
set -Eeuo pipefail

repo_root="${NAS_CONFIG_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)}"
status_file="${NAS_PREFLIGHT_STATUS_FILE:-}"
require_complete="${NAS_PREFLIGHT_REQUIRE_COMPLETE:-0}"
unit_test_timeout="${NAS_UNIT_TEST_TIMEOUT:-180}"
incomplete=()
identity_fixture_lock="${NAS_IDENTITY_LOCK:-}"
fresh_manifest=""

cleanup_preflight() {
  [[ -z "$fresh_manifest" ]] || rm -f -- "$fresh_manifest"
  if [[ -z "${NAS_IDENTITY_LOCK:-}" && -n "$identity_fixture_lock" ]]; then
    rm -f -- "$identity_fixture_lock"
  fi
}

if [[ -z "$identity_fixture_lock" ]]; then
  identity_fixture_lock="$(mktemp "${TMPDIR:-/tmp}/nas-identity-sync-preflight.XXXXXX")"
fi
trap cleanup_preflight EXIT

[[ -d "$repo_root" ]] || { printf 'preflight: missing repository: %s\n' "$repo_root" >&2; exit 1; }
cd -- "$repo_root"

step() {
  printf '\n==> %s\n' "$1"
  shift
  "$@"
}

skip() {
  incomplete+=("$1")
  printf '\nskip: %s\n' "$2"
}

write_status() {
  local result="$1" index
  [[ -n "$status_file" ]] || return 0
  mkdir -p -- "$(dirname -- "$status_file")"
  {
    if ((${#incomplete[@]})); then
      printf '{\n  "incompleteChecks": [\n'
      for index in "${!incomplete[@]}"; do
        printf '    "%s"' "${incomplete[index]}"
        if ((index + 1 < ${#incomplete[@]})); then printf ',\n'; else printf '\n'; fi
      done
      printf '  ],\n'
    else
      printf '{\n  "incompleteChecks": [],\n'
    fi
    printf '  "result": "%s"\n}\n' "$result"
  } >"$status_file"
}

# Development preflight tolerates the known generated locations that documented
# workflows create (both frontend dependency trees, Python bytecode caches, the
# local Ruff cache). Release validation keeps strict staging: with
# NAS_PREFLIGHT_VERIFY_MANIFEST=1 every forbidden artifact is rejected.
if [[ "${NAS_PREFLIGHT_VERIFY_MANIFEST:-0}" == "1" ]]; then
  export NAS_STRUCTURE_STRICT=1
fi
# The installed appliance runs no Python: nas-preflight sets
# NAS_PREFLIGHT_INSTALLED=1 and the Python-based source validators, manifest
# generation and unit tests stay with maintainers and CI.
if [[ "${NAS_PREFLIGHT_INSTALLED:-0}" == "1" ]]; then
  skip python-source-checks "Python source validators and manifest generation are maintainer-only"
else
  step "repository structure" ./scripts/validate-structure.py
  step "V2 architecture boundary" ./scripts/check-architecture-boundary.py
  step "version metadata" ./scripts/check-version.py
  step "mkForce policy" ./scripts/check-mkforce.py
  step "repository data" ./scripts/validate-repository-data.py
  step "documentation links" ./scripts/validate-doc-links.py
  step "custom executable test inventory" ./scripts/validate-test-inventory.py
  step "static security boundaries" ./scripts/security-static-scan.py
  step "Python syntax" ./scripts/validate-python-syntax.py

  fresh_manifest="$(mktemp "${TMPDIR:-/tmp}/nas-preflight-manifest.XXXXXX")"
  step "fresh manifest generation" python3 "$repo_root/scripts/lib/manifest.py" --root "$repo_root" --out "$fresh_manifest"
  step "fresh manifest verification" sha256sum --check --status "$fresh_manifest"
fi

# Generated fuzz/property work is deliberately opt-in during preflight. The
# canonical runner owns parallelization and Hypothesis owns input generation;
# preflight must not maintain a second seed/case-count mutation path. Contract
# checks of preflight itself set NAS_PREFLIGHT_SKIP_FUZZ to prevent recursion.
if [[ "${NAS_PREFLIGHT_INCLUDE_FUZZ:-0}" == "1" && "${NAS_PREFLIGHT_SKIP_FUZZ:-0}" != "1" ]]; then
  if [[ "${NAS_PREFLIGHT_INSTALLED:-0}" == "1" ]]; then
    skip fuzz "Fuzz and executable contracts are maintainer-only"
  else
    step "smart fuzz and executable contracts" ./scripts/run-fuzz.py
  fi
fi

if [[ "${NAS_PREFLIGHT_SKIP_TESTS:-0}" != "1" && "${NAS_PREFLIGHT_INSTALLED:-0}" != "1" ]]; then
  step "Python behavior and contracts" ./scripts/run-unit-tests.py --quiet --timeout "$unit_test_timeout" --jobs "${NAS_UNIT_TEST_JOBS:-4}" --group fast
  step "Maintainer core integration tests" ./scripts/run-unit-tests.py --quiet --timeout "$unit_test_timeout" --jobs 1 --pattern 'test_maintainer_core.py'
  step "Maintainer matrix integration tests" ./scripts/run-unit-tests.py --quiet --timeout "$unit_test_timeout" --jobs 1 --pattern 'test_maintainer_matrix.py'
  step "Maintainer release integration tests" ./scripts/run-unit-tests.py --quiet --timeout "$unit_test_timeout" --jobs 1 --pattern 'test_maintainer_release.py'
  step "Tooling contract tests" ./scripts/run-unit-tests.py --quiet --timeout "$unit_test_timeout" --jobs 1 --pattern 'test_contract_tooling.py'
else
  skip python-tests "Python behavior tests disabled by NAS_PREFLIGHT_SKIP_TESTS or the installed appliance"
fi

printf '\n==> shell syntax\n'
while IFS= read -r -d '' script; do
  bash -n "$script"
done < <(find scripts tests/vm -type f -name '*.sh' -print0 | sort -z)
printf 'shell syntax ok\n'

if command -v node >/dev/null 2>&1; then
  printf '\n==> JavaScript source, Cockpit bundle, and behavior\n'
  while IFS= read -r -d '' script; do
    node --check "$script"
  done < <(find cockpit/src -type f -name '*.js' -print0 | sort -z)
  while IFS= read -r -d '' script; do
    node --check "$script"
  done < <(find cockpit/e2e tests/js-fuzz -type f -name '*.mjs' -print0 2>/dev/null | sort -z)
  node cockpit/build.js --check-source
  cockpit_bundle_available=false
  if [[ "${NAS_PREFLIGHT_SKIP_COCKPIT_BUNDLE:-0}" == "1" ]]; then
    skip cockpit-bundle "Cockpit distribution validation deferred to the production bundle build"
  elif [[ -s cockpit/package-lock.json && -s cockpit/dist/index.js && -s cockpit/dist/index.css && -s cockpit/dist/build-meta.json ]]; then
    node cockpit/build.js --check
    cockpit_bundle_available=true
  else
    skip cockpit-bundle "React/PatternFly distribution or lockfile is absent; restore the reviewed lockfile, run npm ci, and build the bundle on a controlled builder"
  fi
  if [[ -d cockpit/node_modules/typescript ]] || node -e 'require.resolve("typescript")' >/dev/null 2>&1; then
    node scripts/validate-cockpit-jsx.cjs
  elif $cockpit_bundle_available; then
    printf 'JSX parser check covered by the verified shared Cockpit bundle artifact.\n'
  else
    skip cockpit-jsx-syntax "TypeScript parser unavailable and no verified Cockpit bundle exists"
  fi
  if [[ "${NAS_PREFLIGHT_SKIP_TESTS:-0}" != "1" ]]; then
    node --test tests/js/*.test.mjs
  else
    skip javascript-tests "JavaScript behavior tests disabled by NAS_PREFLIGHT_SKIP_TESTS"
  fi
else
  skip node "Node.js unavailable; CI runs JavaScript checks"
fi

if command -v nas-identity-sync >/dev/null 2>&1; then
  step "Authentik fixture" env NAS_IDENTITY_LOCK="$identity_fixture_lock" \
    nas-identity-sync status-fixture "$repo_root/tests/fixtures/authentik-identity.json"
elif command -v go >/dev/null 2>&1; then
  step "Authentik fixture" env NAS_IDENTITY_LOCK="$identity_fixture_lock" \
    go -C "$repo_root/go" run ./cmd/nas-identity-sync status-fixture "$repo_root/tests/fixtures/authentik-identity.json"
else
  skip authentik-fixture "nas-identity-sync and Go are unavailable"
fi

if [[ "${NAS_PREFLIGHT_VERIFY_MANIFEST:-0}" == "1" && "${NAS_PREFLIGHT_INSTALLED:-0}" != "1" ]]; then
  manifest_tmp="$(mktemp -d "${TMPDIR:-/tmp}/nas-manifest-preflight.XXXXXX")"
  manifest_path="$manifest_tmp/MANIFEST.sha256"
  export MANIFEST_PATH="$manifest_path"
  export NAS_TEST_MANIFEST="$manifest_path"
  trap 'cleanup_preflight; rm -rf -- "${manifest_tmp:-}"' EXIT INT TERM HUP
  python3 "$repo_root/scripts/lib/manifest.py" --root "$repo_root" --out "$manifest_path"
  step "release manifest" sha256sum -c "$manifest_path"
fi

if [[ "${NAS_PREFLIGHT_SKIP_TOOLING:-0}" == "1" ]]; then
  skip tooling "Ruff, Pyright, and ShellCheck are owned by dedicated CI steps"
else
  if command -v ruff >/dev/null 2>&1; then
    step "Ruff" ruff check --no-cache services tests scripts
    step "Ruff format" ruff format --check --no-cache services tests scripts
  else
    skip ruff "Ruff unavailable; CI runs it"
  fi

  if command -v pyright >/dev/null 2>&1; then
    step "Pyright" pyright
  else
    skip pyright "Pyright unavailable; CI runs it"
  fi

  if command -v shellcheck >/dev/null 2>&1; then
    mapfile -d '' shell_files < <(find scripts tests/vm -type f -name '*.sh' -print0 | sort -z)
    # Follow explicitly annotated local sources so preflight and the dedicated
    # static CI branch apply the same ShellCheck semantics.
    step "ShellCheck" shellcheck -x "${shell_files[@]}"
  else
    skip shellcheck "ShellCheck unavailable; Nix/CI builds generated shell applications"
  fi
fi

if [[ "${NAS_PREFLIGHT_SKIP_NIX:-0}" == "1" ]]; then
  skip nix "Nix reference configuration evaluation disabled by NAS_PREFLIGHT_SKIP_NIX"
elif command -v nix >/dev/null 2>&1; then
  step "Nix reference configuration evaluation" bash ./scripts/evaluate-reference-configurations.sh
else
  skip nix "Nix unavailable; CI performs reference configuration evaluation and closure builds"
fi

if ((${#incomplete[@]})); then
  write_status partial
  printf '\nPreflight partial: %d check(s) were not executed: %s\n' "${#incomplete[@]}" "${incomplete[*]}"
  if [[ "$require_complete" == "1" ]]; then
    printf 'Complete validation was required.\n' >&2
    exit 2
  fi
else
  write_status passed
  printf '\nPreflight passed completely.\n'
fi
