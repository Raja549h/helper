#!/usr/bin/env bash
# Regenerate the pinned, sha256-hashed dependency locks.
# Needs network once; every later install runs offline from the wheelhouse.
set -euo pipefail
cd "$(dirname "$0")/.."
cd requirements
export CUSTOM_COMPILE_COMMAND="scripts/compile_requirements.sh"
PIP="${PIP:-python -m piptools}"

$PIP compile --generate-hashes --strip-extras -q -o requirements.txt requirements.in
$PIP compile --generate-hashes --strip-extras -q -o requirements-dev.txt requirements-dev.in
$PIP compile --generate-hashes --strip-extras -q -o requirements-optional.txt requirements-optional.in

echo "locks updated:"
wc -l requirements.txt requirements-dev.txt requirements-optional.txt
