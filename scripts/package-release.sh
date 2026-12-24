#!/usr/bin/env bash
# Package the committed tree as a source archive with its manifest, checksum,
# SBOM and provenance. Only committed files can enter the archive.
set -Eeuo pipefail

die() {
  printf 'package-release: %s\n' "$*" >&2
  exit 1
}

if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  echo "Usage: $0 OUTPUT_DIR"
  exit 0
fi
if (($# != 1)) || [[ "$1" == -* ]]; then
  echo "Usage: $0 OUTPUT_DIR" >&2
  exit 2
fi
mkdir -p -- "$1"
output_dir="$(cd -- "$1" && pwd -P)"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ "$(git rev-parse --show-toplevel)" == "$(pwd -P)" ]] || die "packaging needs a Git checkout of this repository"
changes="$(git status --porcelain=v1 --untracked-files=all)"
[[ -z "$changes" ]] || die "commit or remove these changes first:"$'\n'"$changes"
if git ls-files --stage | grep -v '^100'; then
  die "the archive may hold only regular files"
fi

version="$(tr -d '[:space:]' < VERSION)"
# docs/development/releases.md
display_version="$version"
if [[ "$version" =~ ^([0-9]+\.[0-9]+)\.0-alpha\.([0-9]+)$ ]]; then
  display_version="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
fi
name="Nix OS NAS $display_version source"
root="nixos-nas-$version-source-only-unverified"

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
stage="$work/stage/$root"
mkdir -p "$work/stage" "$work/out"
git archive --prefix="$root/" HEAD | tar -xf - -C "$work/stage"
python3 scripts/lib/manifest.py --root "$stage" --out "$stage/MANIFEST.sha256"
NAS_CONFIG_DIR="$stage" NAS_PREFLIGHT_VERIFY_MANIFEST=1 NAS_PREFLIGHT_SKIP_TESTS=1 \
  NAS_PREFLIGHT_STATUS_FILE="$work/preflight.json" "$stage/scripts/preflight.sh"

archive="$work/out/$name.zip"
git archive --format=zip -9 --prefix="$root/" --add-file="$stage/MANIFEST.sha256" --output="$archive" HEAD
python3 -m zipfile -e "$archive" "$work/check"
(cd "$work/check/$root" && sha256sum --check --quiet MANIFEST.sha256)

cp -- "$stage/MANIFEST.sha256" "$work/out/$name.MANIFEST.sha256"
(cd "$work/out" && sha256sum -- "$name.zip" > "$name.zip.sha256")
python3 scripts/lib/sbom.py --root "$stage" > "$work/out/$name.cdx.json"
python3 - "$work" "$name" "$version" "$(git rev-parse HEAD)" "$(git rev-parse 'HEAD^{tree}')" <<'PY'
import hashlib
import json
import os
import pathlib
import sys

work, name, version, commit, tree = sys.argv[1:]
out = pathlib.Path(work, "out")
provenance = {
    "version": version,
    "gitCommit": commit,
    "gitTree": tree,
    "sourceOnly": True,
    "archive": f"{name}.zip",
    "archiveSha256": hashlib.sha256((out / f"{name}.zip").read_bytes()).hexdigest(),
    "manifestSha256": hashlib.sha256((out / f"{name}.MANIFEST.sha256").read_bytes()).hexdigest(),
    "sbomSha256": hashlib.sha256((out / f"{name}.cdx.json").read_bytes()).hexdigest(),
    "preflight": json.loads(pathlib.Path(work, "preflight.json").read_text(encoding="utf-8")),
    "workflowRunId": os.environ.get("GITHUB_RUN_ID"),
}
(out / f"{name}.provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
PY

for asset in "$work/out/"*; do
  [[ ! -e "$output_dir/${asset##*/}" ]] || die "already exists: $output_dir/${asset##*/}"
done
cp -- "$work/out/"* "$output_dir/"
printf 'Packaged %s in %s\n' "$name" "$output_dir"
