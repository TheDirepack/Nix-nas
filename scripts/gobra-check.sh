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

failed=0
for package in "${packages[@]}"; do
  printf '== gobra: %s\n' "$package"
  # The image entrypoint resolves gobra.jar relative to /gobra; config mode
  # resolves project_root against the working directory, so run from /src.
  "$runtime" run --rm --network=none -w /src -v "$PWD:/src:ro" \
    --entrypoint java "$image" -Xss128m -jar /gobra/gobra.jar \
    --config "/src/$package" || failed=1
done
exit "$failed"
