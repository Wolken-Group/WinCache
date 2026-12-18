#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Gibt dem Konto LOKALER DIENST (unter dem WinCache läuft) Leserecht auf den privaten Schlüssel eines Zertifikats aus dem
  Zertifikatsspeicher des Computers (LocalMachine\My). Das ist nötig, wenn WinCache unter Einstellungen > HTTPS die
  Quelle "Windows-Zertifikatsspeicher" verwendet; der Schlüssel selbst bleibt im Speicher und wird nicht exportiert.

.DESCRIPTION
  Das Zertifikat wird über den Fingerabdruck (-Thumbprint) oder den Namen (-Subject; Common Name, DNS-Name oder Teil des
  Inhabers) gewählt. Bei einem Namen wird das gültige Zertifikat mit dem spätesten Ablaufdatum genommen, wie in WinCache.
  Nach einer Erneuerung mit NEUEM Schlüssel muss das Skript erneut laufen (z. B. als Erneuerungs-Hook der
  Zertifizierungsstelle oder als geplante Aufgabe); wird der alte Schlüssel weiterverwendet, ist nichts zu tun.

.EXAMPLE
  .\grant-cert-key.ps1 -Thumbprint 'A1B2C3...'
  .\grant-cert-key.ps1 -Subject cache.firma.example
#>
[CmdletBinding(DefaultParameterSetName = 'Thumbprint')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Thumbprint')][string]$Thumbprint,
    [Parameter(Mandatory, ParameterSetName = 'Subject')][string]$Subject,
    # SID des Kontos, das lesen darf (Standard: LOKALER DIENST)
    [string]$AccountSid = 'S-1-5-19'
)
$ErrorActionPreference = 'Stop'

$now = Get-Date
$all = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.HasPrivateKey })
if ($PSCmdlet.ParameterSetName -eq 'Thumbprint') {
    # Aus der Zertifikatsverwaltung kopierte Fingerabdrücke enthalten oft unsichtbare Zeichen.
    $tp = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    $cert = $all | Where-Object { $_.Thumbprint -eq $tp } | Select-Object -First 1
    if (-not $cert) { throw "Im Speicher LocalMachine\My gibt es kein Zertifikat mit privatem Schlüssel und diesem Fingerabdruck: $Thumbprint" }
} else {
    $q = $Subject.ToLowerInvariant()
    $hits = $all | Where-Object {
        $_.Subject.ToLowerInvariant().Contains($q) -or ($_.DnsNameList | Where-Object { $_.Unicode.ToLowerInvariant() -eq $q })
    } | Where-Object { $_.NotBefore -le $now -and $_.NotAfter -ge $now }
    $cert = $hits | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) { throw "Kein gültiges Zertifikat mit privatem Schlüssel gefunden, das zu '$Subject' passt (LocalMachine\My)" }
}
Write-Host "Zertifikat: $($cert.Subject)  [$($cert.Thumbprint)], gültig bis $($cert.NotAfter)"

# Name der Schlüsseldatei ermitteln (CNG oder klassischer CSP, RSA oder ECDSA)
$name = $null
$rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
if ($rsa) {
    if ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) { $name = $rsa.CspKeyContainerInfo.UniqueKeyContainerName }
    else { $name = $rsa.Key.UniqueName }
} else {
    $ec = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert)
    if ($ec) { $name = $ec.Key.UniqueName }
}
if (-not $name) { throw 'Der Schlüssel des Zertifikats konnte nicht ermittelt werden (nur RSA und ECDSA werden unterstützt).' }

$dirs = @(
    (Join-Path $env:ProgramData 'Microsoft\Crypto\Keys'),
    (Join-Path $env:ProgramData 'Microsoft\Crypto\RSA\MachineKeys'),
    (Join-Path $env:ProgramData 'Microsoft\Crypto\SystemKeys')
)
$file = $null
foreach ($d in $dirs) {
    $p = Join-Path $d $name
    if (Test-Path -LiteralPath $p) { $file = $p; break }
}
if (-not $file) { throw "Die Schlüsseldatei '$name' wurde unter ProgramData\Microsoft\Crypto nicht gefunden (Schlüssel auf Smartcard/TPM-Anbieter?)." }

& "$env:SystemRoot\System32\icacls.exe" $file /grant "*${AccountSid}:R" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Berechtigung konnte nicht gesetzt werden: $file" }

# Prüfen, ob das Konto jetzt lesen darf
$sid = New-Object System.Security.Principal.SecurityIdentifier $AccountSid
$ok = (Get-Acl -LiteralPath $file).Access | Where-Object {
    $_.AccessControlType -eq 'Allow' -and
    $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq $sid.Value -and
    ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Read) -eq [System.Security.AccessControl.FileSystemRights]::Read
}
if (-not $ok) { throw "Leserecht für $AccountSid auf $file ist nicht gesetzt" }
Write-Host "Leserecht für $($sid.Translate([System.Security.Principal.NTAccount]).Value) auf dem Schlüssel gesetzt: $file"
