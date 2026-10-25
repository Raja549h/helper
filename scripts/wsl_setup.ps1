# Build the Linux runner: a WSL distribution, bubblewrap, and a Linux venv at
# <repo>/.venv-linux. That venv is what scripts/local_gate.py and
# scripts/run_evidence.py use to run the kernel-level (network-namespace) proof.
#
# Usage: .\scripts\wsl_setup.ps1 [-Distro <name>]
#
# Nothing here is required to run the Windows suite: it exists so the kernel
# containment claim can be *tested* on this machine instead of asserted. If no
# distribution is installed the script says so and stops rather than pretending.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$RepoWindows = (Get-Location).Path
$VenvWindows = Join-Path $RepoWindows ".venv-linux"

function ConvertTo-WslPath([string]$Path) {
    $full = [System.IO.Path]::GetFullPath($Path)
    $drive = $full.Substring(0, 1).ToLower()
    $rest = $full.Substring(2).Replace('\', '/')
    return "/mnt/$drive$rest"
}

$RepoWsl = ConvertTo-WslPath $RepoWindows
$VenvWsl = ConvertTo-WslPath $VenvWindows

$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if (-not $wsl) {
    Write-Error "wsl.exe is not on this host. Install WSL2 first: 'wsl --install -d Ubuntu', then re-run this script."
    exit 1
}

# ── pick the distribution ──────────────────────────────────────────────────
if ($Distro) {
    $chosen = $Distro
} else {
    $distros = (& wsl.exe -l -q) | ForEach-Object { $_.Replace([char]0, "").Trim() } | Where-Object { $_ }
    $chosen = $distros | Select-Object -First 1
}
if (-not $chosen) {
    Write-Error @"
No WSL distribution is installed, so there is no Linux runner to build.
Install one with (this needs a reboot the first time):
    wsl --install -d Ubuntu
then re-run: .\scripts\wsl_setup.ps1
"@
    exit 1
}
Write-Host "distribution : $chosen"
Write-Host "repository   : $RepoWsl"
Write-Host "linux venv   : $VenvWsl"
Write-Host ""

function Invoke-WslBash([string]$Script) {
    & wsl.exe -d $chosen -e bash -lc $Script
    return $LASTEXITCODE
}

# ── sanity: can we run anything in the distribution at all? ─────────────────
if ((Invoke-WslBash "true") -ne 0) {
    Write-Error "cannot run a command inside '$chosen': start it once with 'wsl -d $chosen' and finish its first-run setup."
    exit 1
}

# ── system packages: bubblewrap is what proves kernel egress denial ─────────
# sudo is used without -n first so the operator is asked for a password
# interactively if their user needs one; if sudo is unavailable the install is
# reported as not run rather than being skipped silently.
$sudoOk = (Invoke-WslBash "sudo -n true") -eq 0
if ($sudoOk) {
    Write-Host "installing bubblewrap and python3-venv (apt)..."
    if ((Invoke-WslBash "sudo -n apt-get update -qq && sudo -n apt-get install -y -qq bubblewrap python3-venv python3-pip") -ne 0) {
        Write-Error "apt-get install failed inside '$chosen'."
        exit 1
    }
} else {
    Write-Warning "passwordless sudo is not available in '$chosen'; install the system packages yourself:"
    Write-Warning "    sudo apt-get update && sudo apt-get install -y bubblewrap python3-venv python3-pip"
}

# ── the Linux venv, used by local_gate.py and run_evidence.py ──────────────
$VenvPy = "$VenvWsl/bin/python"
Write-Host "creating $VenvWsl ..."
if ((Invoke-WslBash "python3 -m venv --clear '$VenvWsl'") -ne 0) {
    Write-Error "python3 -m venv failed: is python3-venv installed in '$chosen'?"
    exit 1
}

Write-Host "installing the project and its test tools into the Linux venv ..."
$install = @(
    "$VenvPy -m pip install --quiet --upgrade pip",
    "cd '$RepoWsl' && $VenvPy -m pip install --quiet -e '.[dev,vault]' pytest-json-report hypothesis"
) -join " && "
if ((Invoke-WslBash $install) -ne 0) {
    Write-Error "installing into the Linux venv failed."
    exit 1
}

# ── prove the runner actually has what the kernel tests need ───────────────
Write-Host ""
Write-Host "verifying the runner:"
$check = @(
    "$VenvPy -c `"import asl, sys; print('python', sys.version.split()[0], '->', asl.__file__)`"",
    "bwrap --version",
    "unshare --net -- true && echo 'unshare --net: ok'",
    "$VenvPy -m pytest --version"
) -join " && "
if ((Invoke-WslBash $check) -ne 0) {
    Write-Error "the Linux runner is incomplete: one of the verification steps above failed."
    exit 1
}

Write-Host ""
Write-Host "Linux runner ready."
Write-Host "  kernel proof : python scripts/run_evidence.py kernel"
Write-Host "  linux suite  : python scripts/local_gate.py --only pytest-linux --only skip-policy-linux"
Write-Host "  linux trials : python scripts/run_evidence.py trials --runner wsl --trials 60"
exit 0
