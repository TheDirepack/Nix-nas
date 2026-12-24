#!/usr/bin/env bash
# Static and unit gates for the Go control plane (go/).
set -euo pipefail
static_only=false
case "${1:-}" in
  "") ;;
  --static-only) static_only=true; shift ;;
  *) echo "usage: $0 [--static-only]" >&2; exit 2 ;;
esac
if (($#)); then
  echo "usage: $0 [--static-only]" >&2
  exit 2
fi
cd "$(dirname "$0")/../go"
export GOFLAGS="${GOFLAGS:--mod=mod}"
# Use the pinned (Nix) toolchain; go.mod's toolchain line names the newest tested.
export GOTOOLCHAIN=local

unformatted="$(gofmt -l .)"
if [[ -n "$unformatted" ]]; then
  printf 'gofmt: unformatted files:\n%s\n' "$unformatted" >&2
  exit 1
fi
go vet ./...
staticcheck ./...
gosec -quiet ./...
# The only package with a file for the black-box tests.
go vet -tags nasblackbox ./cmd/nas-unlock-api
staticcheck -tags nasblackbox ./cmd/nas-unlock-api
gosec -quiet -tags nasblackbox ./cmd/nas-unlock-api
exhaustive ./...
if ! $static_only; then
  go test -count=1 ./...
fi
