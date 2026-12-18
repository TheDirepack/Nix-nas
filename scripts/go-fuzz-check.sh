#!/usr/bin/env bash
set -euo pipefail
# Run every Go fuzz target in the module through the fuzzing engine for a short
# bounded search. Ordinary `go test` executes each target on its seed corpus
# only, so this per-commit search is the randomized qualification for the Go
# implementations that replaced the retired Python property suites.
cd "$(dirname "$0")/../go"
export GOFLAGS="${GOFLAGS:--mod=mod}"
# Use the pinned (Nix) toolchain; go.mod's toolchain line names the newest tested.
export GOTOOLCHAIN=local

fuzztime="${NAS_GO_FUZZTIME:-15s}"
mapfile -t test_files < <(grep -rlE '^func Fuzz[A-Za-z0-9_]+\(f \*testing\.F\)' --include='*_test.go' . | sort)
if ((${#test_files[@]} == 0)); then
  printf 'go-fuzz-check: no Go fuzz targets found\n' >&2
  exit 1
fi
for test_file in "${test_files[@]}"; do
  package=$(dirname "$test_file")
  mapfile -t targets < <(sed -nE 's/^func (Fuzz[A-Za-z0-9_]+)\(f \*testing\.F\).*/\1/p' "$test_file" | sort -u)
  for target in "${targets[@]}"; do
    printf 'go-fuzz-check: %s in %s\n' "$target" "$package"
    go test "./$package" -run '^$' -fuzz "^${target}$" -fuzztime "$fuzztime" -parallel 2
  done
done