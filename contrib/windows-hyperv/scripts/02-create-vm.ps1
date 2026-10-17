# 02-create-vm.ps1
# Requires: Administrator privileges
# This script creates the Domain A untrusted agent VM in Hyper-V.
# It disables integration services to prevent clipboard sharing, host file access, and guest-to-host boundaries.
#
# To undo: Remove-VM -Name "ASL_Agent_VM" -Force

$VMName = "ASL_Agent_VM"
$SwitchName = "ASL_Internal_Switch"

$existingVM = Get-VM -Name $VMName -ErrorAction SilentlyContinue
if ($existingVM) {
    Write-Warning "VM '$VMName' already exists. Exiting."
    exit 0
}

Write-Host "Creating VM: $VMName"
# Note: Requires a VHDX image path. Update this before running.
$VhdPath = "C:\VMs\Ubuntu.vhdx" 

if (-not (Test-Path $VhdPath)) {
    Write-Error "Please update `$VhdPath in this script to point to your base OS image."
    exit 1
}

New-VM -Name $VMName -MemoryStartupBytes 2GB -VHDPath $VhdPath -SwitchName $SwitchName -Generation 2

# Disable Integration Services to harden the boundary
Write-Host "Disabling Integration Services..."
Disable-VMIntegrationService -VMName $VMName -Name "Guest Service Interface"
Disable-VMIntegrationService -VMName $VMName -Name "Data Exchange"
Disable-VMIntegrationService -VMName $VMName -Name "Key-Value Pair Exchange"

Write-Host "VM '$VMName' created successfully. Checkpoint will be required after OS initialization."
