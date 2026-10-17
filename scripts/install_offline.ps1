# Install ASL and its test tools fully offline, verifying every wheel hash.
# Usage: .\scripts\install_offline.ps1 [-Optional]
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

$pip = if ($env:PIP) { $env:PIP } else { "python -m pip" }
$locks = @("requirements/requirements.txt", "requirements/requirements-dev.txt")
$sources = "wheelhouse"

if (-not (Test-Path "wheelhouse") -and (Test-Path "wheelhouse-linux")) {
    $sources = "wheelhouse-linux"
}

if ($Optional) { $locks += "requirements/requirements-optional.txt" }

$args = @("install", "--no-index", "--no-input", "--no-deps", "--require-hashes", "--find-links", $sources)
foreach ($lock in $locks) { $args += @("-r", $lock) }

Invoke-Expression "$pip $($args -join ' ')"
Invoke-Expression "$pip check"
Write-Host "offline install verified from $sources"
