#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Beendet WinCache und entfernt die Aufgaben "WinCache" und "WinCacheUpdate".
#>
$ErrorActionPreference = 'SilentlyContinue'

foreach ($name in 'WinCache', 'WinCacheUpdate') {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        Disable-ScheduledTask -TaskName $name | Out-Null
        Stop-ScheduledTask -TaskName $name
    }
}
Get-Process -Name wincache -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1
foreach ($name in 'WinCache', 'WinCacheUpdate') {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
}
exit 0
