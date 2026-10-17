# 01-hyperv-network.ps1
# Requires: Administrator privileges
# This script creates an internal virtual switch in Hyper-V for the agent VM.
# It does NOT enable NAT, ensuring the VM has no internet access by default.
#
# To undo: Remove-VMSwitch -Name "ASL_Internal_Switch" -Force

# Check Windows edition
$edition = (Get-WmiObject -Class Win32_OperatingSystem).Caption
if ($edition -notmatch "Pro|Enterprise|Education") {
    Write-Warning "Hyper-V is generally only available on Windows 10/11 Pro or Enterprise. You appear to be on: $edition"
    Write-Warning "If Hyper-V is unavailable, you must use an alternative hypervisor (VirtualBox, VMware) or a separate physical machine."
}

# Ensure Hyper-V module is available
if (-not (Get-Module -ListAvailable -Name Hyper-V)) {
    Write-Error "Hyper-V PowerShell module is not installed. Enable Hyper-V features first."
    exit 1
}

$SwitchName = "ASL_Internal_Switch"

# Create the internal switch
$existingSwitch = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
if (-not $existingSwitch) {
    Write-Host "Creating Internal Virtual Switch: $SwitchName"
    New-VMSwitch -Name $SwitchName -SwitchType Internal
} else {
    Write-Host "Virtual Switch '$SwitchName' already exists."
}

Write-Host "Network setup complete. Domain A (VM) will be bound to this switch."
