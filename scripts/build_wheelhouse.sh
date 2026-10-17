#!/usr/bin/env bash
# Build the offline wheelhouse from the pinned, hashed locks.
# This is the ONLY step that needs network. Afterwards, installs are offline.
#
#   scripts/build_wheelhouse.sh              # wheels for this host
#   scripts/build_wheelhouse.sh --linux      # manylinux wheels for CI/WSL2
set -euo pipefail
cd "$(dirname "$0")/.."

PIP="${PIP:-python -m pip}"
OUT="wheelhouse"
EXTRA=()

if [[ "${1:-}" == "--linux" ]]; then
  OUT="wheelhouse-linux"
  EXTRA=(--only-binary=:all: --platform manylinux2014_x86_64 --python-version 3.11)
fi

rm -rf "$OUT"
mkdir -p "$OUT"

# --require-hashes makes pip verify every wheel against the lock before storing it.
$PIP download --require-hashes --no-deps "${EXTRA[@]}" \
  -r requirements/requirements.txt \
  -r requirements/requirements-dev.txt \
  -d "$OUT"

echo "wheelhouse: $OUT ($(ls -1 "$OUT" | wc -l) artifacts, $(du -sh "$OUT" | cut -f1))"
