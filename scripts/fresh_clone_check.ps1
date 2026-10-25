# Prove the *committed* tree passes from scratch: clone HEAD into a temp
# directory, build a brand-new venv, install, and run the suite plus the skip
# policy there. Nothing from the working tree is reused -- an untracked file or
# a stale artifact in this checkout cannot make the check pass.
#
# Usage: .\scripts\fresh_clone_check.ps1 [-Fast] [-Keep] [-Wheelhouse <path>]
#
#   -Fast       run the quick suite only (slow-marked trials deselected)
#   -Keep       leave the temp clone in place for inspection
#   -Wheelhouse where the hash-verified wheels live (default: .\wheelhouse,
#               falling back to .\wheelhouse-linux)
#
# The install is offline and hash-verified when a wheelhouse is present, so the
# check needs no network. Without one it falls back to a normal install and says
# so -- an online install is reported, never hidden.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$Repo = (Get-Location).Path

$Wheel = if ($Wheelhouse) { $Wheelhouse } elseif (Test-Path "wheelhouse") { "wheelhouse" } `
    elseif (Test-Path "wheelhouse-linux") { "wheelhouse-linux" } else { $null }

$Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("asl-fresh-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
$Clone = Join-Path $Tmp "asl"
$Venv = Join-Path $Tmp "venv"

function Fail([string]$Message) {
    Write-Error $Message
    if (-not $Keep) { Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue }
    exit 1
}

try {
    New-Item -ItemType Directory -Path $Tmp -Force | Out-Null

    # ── 1. a fresh clone of HEAD (local, no network) ────────────────────────
    Write-Host "cloning HEAD into $Clone ..."
    & git clone --quiet --no-hardlinks $Repo $Clone
    if ($LASTEXITCODE -ne 0) { Fail "git clone failed" }
    $head = (& git -C $Clone rev-parse HEAD).Trim()
    Write-Host "  HEAD: $head"
    if (& git -C $Clone status --porcelain) { Fail "the fresh clone is not clean" }

    # ── 2. a brand-new interpreter, nothing inherited ───────────────────────
    Write-Host "creating the fresh venv ..."
    if (Get-Command py -ErrorAction SilentlyContinue) { & py -3.11 -m venv $Venv }
    else { & python -m venv $Venv }
    if ($LASTEXITCODE -ne 0) { Fail "creating the fresh venv failed" }
    $Py = Join-Path $Venv "Scripts\python.exe"

    # ── 3. install, offline and hash-verified where possible ────────────────
    if ($Wheel) {
        $wheelPath = (Resolve-Path $Wheel).Path
        Write-Host "installing offline from $wheelPath (hash-verified) ..."
        $locks = @("requirements\requirements.txt", "requirements\requirements-dev.txt")
        $optional = Join-Path $Clone "requirements\requirements-optional.txt"
        if (Test-Path $optional) { $locks += "requirements\requirements-optional.txt" }
        $argv = @("-m", "pip", "install", "--no-index", "--no-input", "--no-deps",
            "--require-hashes", "--find-links", $wheelPath)
        foreach ($lock in $locks) { $argv += @("-r", (Join-Path $Clone $lock)) }
        Push-Location $Clone
        & $Py @argv
        $code = $LASTEXITCODE
        Pop-Location
        if ($code -ne 0) { Fail "the offline install failed" }
    } else {
        Write-Warning "no wheelhouse found: falling back to an ONLINE install from PyPI (this check is not offline)."
        Push-Location $Clone
        & $Py -m pip install --quiet --upgrade pip
        & $Py -m pip install --quiet -e ".[dev,vault]"
        $code = $LASTEXITCODE
        Pop-Location
        if ($code -ne 0) { Fail "the online install failed" }
    }

    # The project itself is imported from the clone's src, exactly as the CI RAM
    # gate step does it (PYTHONPATH: src).
    $env:PYTHONPATH = Join-Path $Clone "src"

    # ── 4. the suite and the skip policy, run inside the clone ──────────────
    $markers = if ($Fast) { @("-m", "not slow") } else { @() }
    Write-Host "running the suite in the fresh clone ..."
    Push-Location $Clone
    & $Py -m pytest tests/ -q -p no:cacheprovider @markers
    $code = $LASTEXITCODE
    Pop-Location
    if ($code -ne 0) { Fail "the suite failed in the fresh clone (pytest exit $code)" }

    Write-Host "checking the skip policy in the fresh clone ..."
    Push-Location $Clone
    & $Py scripts\check_skip_policy.py
    $code = $LASTEXITCODE
    Pop-Location
    if ($code -ne 0) { Fail "the skip policy failed in the fresh clone" }

    Write-Host ""
    Write-Host "FRESH CLONE OK: HEAD $head passed from a clean checkout."
    if ($Wheel) { Write-Host "  install: offline, hash-verified from $Wheel" }
    else { Write-Host "  install: ONLINE (no wheelhouse was available)" }
    if ($Keep) { Write-Host "  kept: $Tmp" }
    exit 0
}
finally {
    if (-not $Keep) { Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue }
}
