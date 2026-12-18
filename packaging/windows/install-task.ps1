#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Registriert die Aufgabe "WinCache" (Aufgabenplanung): Start beim Systemstart als SYSTEM,
  Neustart nach Fehlern und nach einem im Web-Interface angeforderten Neustart (Beenden mit Code 75),
  keine Zeitbegrenzung.
#>
param(
    [string]$InstallDir = $PSScriptRoot,
    [string]$DataDir = (Join-Path $env:ProgramData 'WinCache'),
    [switch]$NoStart
)
$ErrorActionPreference = 'Stop'

$exe = Join-Path $InstallDir 'wincache.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "wincache.exe nicht gefunden: $exe" }

$arguments = '--data-dir "{0}"' -f $DataDir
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

# Ohne eingerichtete Datenbank (database.json) startet WinCache nicht; die Aufgabe wartet auf den nächsten Systemstart.
$dbReady = Test-Path -LiteralPath (Join-Path $DataDir 'database.json')
if (-not $NoStart -and $dbReady) { Start-ScheduledTask -TaskName 'WinCache' }
elseif (-not $dbReady) { Write-Host 'Hinweis: Die Datenbank ist noch nicht eingerichtet (wincache.exe db-setup).' }
Write-Host 'Aufgabe "WinCache" ist eingerichtet.'
