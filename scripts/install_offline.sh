#!/usr/bin/env bash
# Install ASL and its test tools fully offline, verifying every wheel hash.
#   scripts/install_offline.sh [--optional]
set -euo pipefail
cd "$(dirname "$0")/.."

PIP="${PIP:-python -m pip}"
LOCK="requirements/requirements.txt requirements/requirements-dev.txt"
SOURCES="wheelhouse"
ARGS=()

if [[ ! -d wheelhouse && -d wheelhouse-linux ]]; then
  SOURCES="wheelhouse-linux"
fi

if [[ "${1:-}" == "--optional" ]]; then
  LOCK="$LOCK requirements/requirements-optional.txt"
fi

for lock in $LOCK; do ARGS+=(-r "$lock"); done

$PIP install --no-index --no-input --no-deps --require-hashes \
  --find-links "$SOURCES" "${ARGS[@]}"

$PIP check
echo "offline install verified from $SOURCES"
