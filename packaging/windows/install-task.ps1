#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Registriert die Aufgabe "WinCache" (Aufgabenplanung): Start beim Systemstart unter dem eingeschränkten Konto
  LOKALER DIENST (S-1-5-19, kein SYSTEM, keine Administratorrechte), keine Zeitbegrenzung. Das Programm läuft mit --supervise: Der Überwacher startet es nach einem im Web-Interface
  angeforderten Neustart (Beenden mit Code 75) sofort und nach Abstürzen mit Wartezeit neu. Zusätzlich startet die
  Aufgabenplanung die Aufgabe nach Fehlern neu.

  Zusätzlich wird die Aufgabe "WinCacheUpdate" (SYSTEM, ohne Auslöser) angelegt. Sie führt ausschließlich apply-update.ps1
  aus und darf vom Konto LOKALER DIENST gestartet werden. So braucht der laufende Dienst selbst keine erhöhten Rechte; nur
  der Installer-Aufruf beim Update läuft mit SYSTEM.
#>
param(
    [string]$InstallDir = $PSScriptRoot,
    [string]$DataDir = (Join-Path $env:ProgramData 'WinCache'),
    [switch]$NoStart
)
$ErrorActionPreference = 'Stop'

$exe = Join-Path $InstallDir 'wincache.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "wincache.exe nicht gefunden: $exe" }

$lsSid  = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-19'
$sysSid = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'
$lsName  = $lsSid.Translate([System.Security.Principal.NTAccount]).Value
$sysName = $sysSid.Translate([System.Security.Principal.NTAccount]).Value

# Datenverzeichnis: Vollzugriff für SYSTEM und Administratoren, Ändern für LOKALER DIENST (Schlüssel, Zugangsdaten, Cache, Protokoll).
# Das gilt auch bei einem Upgrade einer Installation, die bisher als SYSTEM lief; die Berechtigung wird an vorhandene Dateien vererbt.
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
& "$env:SystemRoot\System32\icacls.exe" $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Berechtigungen des Datenverzeichnisses konnten nicht gesetzt werden' }

$arguments = '--supervise --data-dir "{0}"' -f $DataDir
$action    = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $InstallDir
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId $lsName -LogonType ServiceAccount -RunLevel Limited
$settings  = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName 'WinCache' -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings `
    -Description 'WinCache - Caching-Server fuer Microsoft-Inhalte' -Force | Out-Null

# Update-Aufgabe: SYSTEM, kein Auslöser; nur über den Aufruf des Dienstes (schtasks /Run) startbar.
$applyScript = Join-Path $InstallDir 'apply-update.ps1'
if (-not (Test-Path -LiteralPath $applyScript)) { throw "apply-update.ps1 nicht gefunden: $applyScript" }
$updArgs = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -DataDir "{1}"' -f $applyScript, $DataDir
$updAction = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -Argument $updArgs
$updPrincipal = New-ScheduledTaskPrincipal -UserId $sysName -LogonType ServiceAccount -RunLevel Highest
$updSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName 'WinCacheUpdate' -Action $updAction -Principal $updPrincipal -Settings $updSettings `
    -Description 'WinCache - Update installieren (nur auf Anforderung des Dienstes)' -Force | Out-Null
# Zugriff: SYSTEM und Administratoren voll, LOKALER DIENST darf lesen und starten.
$sddl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;LS)'
$ts = New-Object -ComObject 'Schedule.Service'
$ts.Connect()
$ts.GetFolder('\').GetTask('WinCacheUpdate').SetSecurityDescriptor($sddl, 0)

# Ohne eingerichtete Datenbank (database.json) startet WinCache nicht; die Aufgabe wartet auf den nächsten Systemstart.
$dbReady = Test-Path -LiteralPath (Join-Path $DataDir 'database.json')
if (-not $NoStart -and $dbReady) { Start-ScheduledTask -TaskName 'WinCache' }
elseif (-not $dbReady) { Write-Host 'Hinweis: Die Datenbank ist noch nicht eingerichtet (wincache.exe db-setup).' }
Write-Host 'Aufgabe "WinCache" ist eingerichtet.'
