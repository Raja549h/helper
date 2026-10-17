# Build the offline wheelhouse from the pinned, hashed locks (Windows).
# This is the ONLY step that needs network. Afterwards, installs are offline.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

$pip = if ($env:PIP) { $env:PIP } else { "python -m pip" }
$out = "wheelhouse"
$extra = @()

if ($args.Length -gt 0 -and $args[0] -eq "--linux") {
    $out = "wheelhouse-linux"
    $extra = @("--only-binary=:all:", "--platform", "manylinux2014_x86_64", "--python-version", "3.11")
}

if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Path $out | Out-Null

# --require-hashes makes pip verify every wheel against the lock before storing it.
Invoke-Expression "$pip download --require-hashes --no-deps $extra -r requirements/requirements.txt -r requirements/requirements-dev.txt -d $out"

$count = (Get-ChildItem $out -File).Count
Write-Host "wheelhouse: $out ($count artifacts)"
