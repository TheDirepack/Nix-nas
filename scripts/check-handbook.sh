#!/usr/bin/env bash
# Builds the handbook without the pages that only the build of the NAS can write.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

generator=modules/nas/internal/documentation-tools.nix
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cp -R docs "$work/docs"
while IFS= read -r page; do
  [[ -e "$work/docs/src/$page" ]] && continue
  name="$(basename "$page" .md)"
  if ! grep -qF -- "$name" "$generator"; then
    echo "SUMMARY.md lists $page, which neither exists nor comes from $generator." >&2
    exit 1
  fi
  touch "$work/docs/src/$page"
done < <(sed -n 's/.*](\(.*\.md\)).*/\1/p' docs/src/SUMMARY.md)
mdbook build "$work/docs" --dest-dir "$work/book"
[[ -s "$work/book/index.html" ]]
