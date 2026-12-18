#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Registriert die Aufgabe "WinCache" (Aufgabenplanung): Start beim Systemstart als SYSTEM,
  Neustart nach Fehlern, keine Zeitbegrenzung.
#>
param(
    [string]$InstallDir = $PSScriptRoot,
    [string]$ConfigPath = (Join-Path $env:ProgramData 'WinCache\wincache.toml'),
    [switch]$NoStart
)
$ErrorActionPreference = 'Stop'

$exe = Join-Path $InstallDir 'wincache.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "wincache.exe nicht gefunden: $exe" }

$arguments = '--config "{0}"' -f $ConfigPath
$action    = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $InstallDir
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName 'WinCache' -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings `
    -Description 'WinCache - Caching-Server fuer Microsoft-Inhalte' -Force | Out-Null

if (-not $NoStart) { Start-ScheduledTask -TaskName 'WinCache' }
Write-Host 'Aufgabe "WinCache" ist eingerichtet.'
