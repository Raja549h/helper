# Regenerate the pinned, sha256-hashed dependency locks (Windows).
# Needs network once; every later install runs offline from the wheelhouse.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
Set-Location requirements
$env:CUSTOM_COMPILE_COMMAND = "scripts/compile_requirements.ps1"

python -m piptools compile --generate-hashes --strip-extras -q -o requirements.txt requirements.in
python -m piptools compile --generate-hashes --strip-extras -q -o requirements-dev.txt requirements-dev.in
python -m piptools compile --generate-hashes --strip-extras -q -o requirements-optional.txt requirements-optional.in

Write-Host "locks updated"
