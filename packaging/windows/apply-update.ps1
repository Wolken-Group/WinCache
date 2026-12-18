#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Führt das vom Dienst heruntergeladene Update aus (Aufgabe "WinCacheUpdate", SYSTEM).
.DESCRIPTION
  Der Dienst WinCache läuft ohne erhöhte Rechte und legt den geprüften Installer als <DataDir>\updates\setup.exe ab. Dieses Skript
  liegt im Installationsverzeichnis (nur für Administratoren schreibbar), verschiebt die Datei in ein nur für SYSTEM und
  Administratoren zugängliches Verzeichnis, damit sie nicht mehr vom Dienst verändert werden kann, und startet sie still.
  Das Installationsprotokoll wird danach nach <DataDir>\updates\update.log kopiert.
#>
param(
    [Parameter(Mandatory)][string]$DataDir
)
$ErrorActionPreference = 'Stop'

$updates = Join-Path $DataDir 'updates'
$src = Join-Path $updates 'setup.exe'
$log = Join-Path $updates 'update.log'
if (-not (Test-Path -LiteralPath $src)) { exit 0 }

$item = Get-Item -LiteralPath $src -Force
if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    Remove-Item -LiteralPath $src -Force -Recurse
    throw 'setup.exe ist keine normale Datei'
}

$work = Join-Path $env:SystemRoot ('Temp\wincache-update-' + [guid]::NewGuid().ToString('N'))
$workLog = Join-Path $work 'update.log'
$code = 1
New-Item -ItemType Directory -Path $work | Out-Null
try {
    & "$env:SystemRoot\System32\icacls.exe" $work /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Arbeitsverzeichnis konnte nicht gesichert werden' }
    $setup = Join-Path $work 'setup.exe'
    Move-Item -LiteralPath $src -Destination $setup -Force
    $head = [byte[]]::new(2)
    $fs = [IO.File]::OpenRead($setup)
    try { [void]$fs.Read($head, 0, 2) } finally { $fs.Dispose() }
    if ($head[0] -ne 0x4D -or $head[1] -ne 0x5A) { throw 'setup.exe ist keine ausführbare Datei' }

    $p = Start-Process -FilePath $setup -Wait -PassThru -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-', "/LOG=`"$workLog`""
    $code = $p.ExitCode
}
finally {
    # Das Protokoll liegt im Zielverzeichnis des Dienstes: vorhandenes Objekt entfernen, dann kopieren (kein Folgen von Verknüpfungen).
    if (Test-Path -LiteralPath $workLog) {
        Remove-Item -LiteralPath $log -Force -Recurse -ErrorAction SilentlyContinue
        Copy-Item -LiteralPath $workLog -Destination $log -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
exit $code
