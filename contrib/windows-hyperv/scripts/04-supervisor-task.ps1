# 04-supervisor-task.ps1
# Requires: Administrator privileges
# Registers the Hyper-V dead-man supervisor as a SYSTEM scheduled task, so lease
# enforcement runs in a process the agent cannot reach or rewrite.
#
# To undo: Unregister-ScheduledTask -TaskName "ASL_Supervisor" -Confirm:$false

[CmdletBinding()]
param(
    [string]$RepoRoot = "C:\ASL",
    [string]$PythonExe = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$TaskName = "ASL_Supervisor"
$SourceRoot = Join-Path $RepoRoot "src"

# 1. The interpreter, resolved once here instead of looked up on every run.
# Handing Task Scheduler a bare -Execute python.exe leaves the lookup to whoever
# owns SYSTEM's PATH, and that lookup happens on every single run.
if ([string]::IsNullOrWhiteSpace($PythonExe)) {
    $found = Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $found) {
        throw "python.exe is not on PATH. Re-run with -PythonExe <full path to the interpreter>."
    }
    $PythonExe = $found.Source
}
if (-not [System.IO.Path]::IsPathRooted($PythonExe)) {
    throw "-PythonExe must be an absolute path; got '$PythonExe'."
}
if (-not (Test-Path -LiteralPath $PythonExe -PathType Leaf)) {
    throw "No interpreter at '$PythonExe'."
}
$PythonExe = (Resolve-Path -LiteralPath $PythonExe).ProviderPath

# A per-user install (typically %LOCALAPPDATA%) is writable by that user, which
# makes it a SYSTEM code path. Only a machine-wide root is acceptable here.
$MachineRoots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, (Join-Path $env:windir "System32")) |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
    ForEach-Object { $_.TrimEnd("\") + "\" }
$MachineWide = @($MachineRoots | Where-Object {
    $PythonExe.StartsWith($_, [System.StringComparison]::OrdinalIgnoreCase)
}).Count -gt 0
if (-not $MachineWide) {
    throw "'$PythonExe' is not under a machine-wide install root ($($MachineRoots -join ', '))."
}

# 2. The tree the task executes from.
if (-not (Test-Path -LiteralPath $SourceRoot -PathType Container)) {
    throw "Expected the ASL source tree at '$SourceRoot'. Pass -RepoRoot for a non-default location."
}

# The supervisor source is the kill path, so everything under the repo root that
# SYSTEM is about to execute is made writable by SYSTEM and Administrators only.
# /inheritance:r drops the inherited Users and CREATOR OWNER write ACEs, /grant:r
# replaces rather than appends, and /T re-applies to children whose DACLs already
# materialized an explicit user ACE. SIDs are used instead of names so this reads
# the same on a localized Windows: S-1-5-18 = SYSTEM, S-1-5-32 = BUILTIN\Administrators.
# On a checkout that runs the gateway as an ordinary account, keep that account's
# ASL_STATE_DIR outside $RepoRoot; state an agent can rewrite is not state.
Write-Host "Locking $RepoRoot to SYSTEM + Administrators (this rewrites child DACLs, /T)..."
& icacls $RepoRoot /T /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32:(OI)(CI)F"
if ($LASTEXITCODE -ne 0) {
    throw "icacls failed on '$RepoRoot' with exit code $LASTEXITCODE."
}

# 3. The task. -m asl.safety.hyperv_kill is the single entry point into the
# supervisor; there is exactly one hyperv_kill.py in this repository, and a
# second path into the kill logic is a second path that can drift from it.
# -B keeps SYSTEM from writing __pycache__ into a tree the operator reads.
$Action = New-ScheduledTaskAction `
    -Execute $PythonExe `
    -Argument "-NoProfile -B -m asl.safety.hyperv_kill" `
    -WorkingDirectory $SourceRoot

# ExecutionTimeLimit Zero means "never time out": a lease enforcement that Task
# Scheduler stops mid Stop-VM leaves a VM running with no one watching it.
# RestartCount/RestartInterval matter because main() exits 1 when a kill did not
# land, and a dead-man switch that stops after one failed pass is not one.
$Settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries

$Startup = New-ScheduledTaskTrigger -AtStartup
# AtStartup checks the lease once, at boot, and main() then returns: enforcement
# would stop there. The pass is re-fired every minute so a gateway that dies an
# hour later still has something powering the VM off.
$Recurring = New-ScheduledTaskTrigger -Once -At (Get-Date).Date `
    -RepetitionInterval (New-TimeSpan -Minutes 1)

$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Write-Host "Registering $TaskName with $PythonExe..."
Register-ScheduledTask -TaskName $TaskName -Action $Action `
    -Trigger @($Startup, $Recurring) -Principal $Principal -Settings $Settings -Force

# Read back the three settings the task is supposed to carry, rather than
# asserting them from the call site.
Get-ScheduledTask -TaskName $TaskName |
    Select-Object -ExpandProperty Settings |
    Select-Object ExecutionTimeLimit, RestartCount, RestartInterval

Write-Host "Task registered. It enforces leases as SYSTEM every minute and after each boot."
