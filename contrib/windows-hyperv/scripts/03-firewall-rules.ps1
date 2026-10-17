# 03-firewall-rules.ps1
# Requires: Administrator privileges
# This script locks down the host so that Domain A (the VM) can ONLY reach Domain B (Monitor) on the exact gateway port (8000).
# Everything else is DENY by default.
#
# To undo: 
# Remove-NetFirewallRule -DisplayName "ASL_Allow_Gateway"
# Remove-NetFirewallRule -DisplayName "ASL_Deny_All_From_VM"

$GatewayPort = 8000
# The IP Subnet assigned to ASL_Internal_Switch (example: 192.168.100.0/24)
$VMSubnet = "192.168.100.0/24" 

Write-Host "Creating Allow rule for Gateway on port $GatewayPort..."
New-NetFirewallRule -DisplayName "ASL_Allow_Gateway" `
    -Direction Inbound -Action Allow -Protocol TCP `
    -LocalPort $GatewayPort -RemoteAddress $VMSubnet `
    -Profile Any

Write-Host "Creating Deny rule for all other traffic from VM subnet..."
New-NetFirewallRule -DisplayName "ASL_Deny_All_From_VM" `
    -Direction Inbound -Action Block `
    -RemoteAddress $VMSubnet `
    -Profile Any

Write-Host "Firewall rules applied. VM is isolated."
