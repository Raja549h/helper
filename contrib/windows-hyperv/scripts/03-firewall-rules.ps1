# 03-firewall-rules.ps1
# Requires: Administrator privileges
# Locks the host down so Domain A (the agent VM) can reach Domain B (the monitor)
# on exactly one TCP port and nothing else.
#
# To undo:
#   Remove-NetFirewallRule -DisplayName "ASL_Allow_Gateway"
#   Set-NetFirewallProfile -Name Domain,Public,Private -DefaultInboundAction NotConfigured

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$GatewayPort = 8000
# The subnet assigned to ASL_Internal_Switch (see 01-hyperv-network.ps1).
$VMSubnet = "192.168.100.0/24"
$Profiles = "Domain", "Public", "Private"

# Retire the blanket rule this script used to install. Windows Firewall ranks a
# matching Block above any matching Allow, so "allow TCP/8000 from the VM subnet"
# next to "block everything from the VM subnet" meant the VM reached nothing,
# gateway included. Default-deny belongs to the profile instead: it also covers
# sources outside $VMSubnet, and it leaves the rule below as the only way in.
Write-Host "Removing the superseded ASL_Deny_All_From_VM rule..."
Get-NetFirewallRule -DisplayName "ASL_Deny_All_From_VM" -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule

Write-Host "Creating Allow rule for the gateway on port $GatewayPort from $VMSubnet..."
New-NetFirewallRule -DisplayName "ASL_Allow_Gateway" `
    -Description "Only path from the agent VM subnet into this host's ASL gateway." `
    -Direction Inbound -Action Allow -Protocol TCP `
    -LocalPort $GatewayPort -RemoteAddress $VMSubnet `
    -Profile Any -Enabled True

# The built-in Remote Desktop and file-sharing rules are Allow rules of their
# own, so default-deny inbound does not lock the operator out of the host.
Write-Host "Setting default inbound action to Block on: $($Profiles -join ', ')..."
Set-NetFirewallProfile -Name $Profiles -DefaultInboundAction Block

foreach ($profile in (Get-NetFirewallProfile -Name $Profiles)) {
    if ($profile.DefaultInboundAction -ne "Block") {
        throw "Profile $($profile.Name) reports DefaultInboundAction=$($profile.DefaultInboundAction); expected Block (a GPO may own this profile)."
    }
}

Write-Host "Inbound is Block by default on all three profiles; $VMSubnet reaches TCP/$GatewayPort only."
Write-Host "Not covered here: traffic this host initiates toward the VM, and anything the"
Write-Host "VM sends out - that is the no-NAT internal switch in 01-hyperv-network.ps1."
