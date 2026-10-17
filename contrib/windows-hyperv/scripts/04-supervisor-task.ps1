# 04-supervisor-task.ps1
# Requires: Administrator privileges
# Creates a scheduled task to run the ASL Hyper-V Supervisor process outside the agent's reach.
#
# To undo: Unregister-ScheduledTask -TaskName "ASL_Supervisor" -Confirm:$false

$Action = New-ScheduledTaskAction -Execute "python.exe" -Argument "C:\ASL\src\asl\safety\hyperv_kill.py"
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Write-Host "Registering ASL_Supervisor task..."
Register-ScheduledTask -TaskName "ASL_Supervisor" -Action $Action -Trigger $Trigger -Principal $Principal

Write-Host "Task registered. It will enforce leases and execute Stop-VM."
