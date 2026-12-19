# Installation

Voraussetzungen und Installation unter Linux und Windows.

## Voraussetzungen

- **PostgreSQL ab Version 14.** Alle Einstellungen, Statistiken und Protokolle liegen in einer PostgreSQL-Datenbank
  (lokal oder auf einem anderen Server). Eine Konfigurationsdatei gibt es nicht.
- Für die Anmeldung am Web-Interface: ein Active-Directory-Domänencontroller (LDAPS oder LDAP mit StartTLS).
- Cache-Platte mit genug Platz (Standard 100 GiB, im Web-Interface einstellbar).

## Installation

Pakete gibt es unter [Releases](https://github.com/Wolken-Group/WinCache/releases). Jedes Release enthält
`wincache_<Version>_amd64.deb`, `WinCache-Setup-<Version>.exe` und `SHA256SUMS`.

### Linux (Debian, Ubuntu)

```
sudo apt install postgresql          # falls noch kein PostgreSQL auf dem Rechner läuft
sudo apt install ./wincache_<Version>_amd64.deb
```

Das Paket legt den Benutzer `wincache` an, richtet – wenn auf demselben Rechner ein PostgreSQL läuft – die Datenbank und die
Rolle `wincache` ein (Anmeldung über den Unix-Socket, kein Kennwort nötig), startet den systemd-Dienst `wincache`
(Port 80 und 8080) und aktiviert den Update-Helfer (`wincache-update.path`).

Liegt die Datenbank auf einem anderen Server (oder wurde keine gefunden), richtet man sie einmal von Hand ein; der Dienst
startet erst danach:

```
sudo -u wincache env WINCACHE_DB_PASSWORD='…' wincache db-setup --host db.firma.example --database wincache --user wincache --sslmode require
sudo systemctl restart wincache
```

`db-setup` prüft die Verbindung, legt das Schema an und speichert die Zugangsdaten **verschlüsselt** (AES-256-GCM,
Schlüssel `secret.key`, beide nur für den Dienst lesbar) in `database.json`.

| | |
|---|---|
| Daten, Cache, Zugangsdaten der Datenbank | `/var/lib/wincache` |
| Protokoll | Web-Interface › Protokoll, außerdem `journalctl -u wincache` und `/var/lib/wincache/wincache.log` |
| Neustart | im Web-Interface (Einstellungen › System) oder `sudo systemctl restart wincache` |
| Deinstallieren | `sudo apt remove wincache` (behält Daten und Datenbank), `sudo apt purge wincache` (löscht alles samt Cache und lokaler Datenbank) |

Liegt der Cache außerhalb von `/var/lib/wincache`, braucht der Dienst dort Schreibrechte:
`sudo systemctl edit wincache` → `[Service]` / `ReadWritePaths=/pfad/zum/cache`.

### Windows

`WinCache-Setup-<Version>.exe` als Administrator ausführen. Der Installer

- kopiert das Programm nach `C:\Program Files\WinCache`,
- fragt auf einer eigenen Seite die **PostgreSQL-Datenbank** ab (Server, Port, Datenbank, Benutzer, Kennwort, TLS-Modus), prüft
  die Verbindung, legt das Schema an und speichert die Zugangsdaten verschlüsselt; die Datenbank selbst muss vorher existieren
  (`CREATE DATABASE wincache`),
- legt `C:\ProgramData\WinCache` an (Zugangsdaten, Cache, Protokoll `wincache.log`) und beschränkt den Zugriff auf SYSTEM, Administratoren und das Dienstkonto (Lokaler Dienst),
- richtet die Aufgabe **WinCache** in der Aufgabenplanung ein (beim Systemstart, **nicht als `SYSTEM`, sondern als `LOKALER DIENST`** ohne Administratorrechte; Neustart nach Fehlern und nach
  einem im Web-Interface angeforderten Neustart durch einen kleinen Überwacher im Programm, keine Zeitbegrenzung)
  und die Aufgabe **WinCacheUpdate** (als `SYSTEM`, ohne Auslöser, nur für Updates, siehe unten),
- Ein eigener Cache-Pfad außerhalb von `C:\ProgramData\WinCache` braucht für `NT AUTHORITY\LOCAL SERVICE` das Recht „Ändern“
  (`icacls <Pfad> /grant "*S-1-5-19:(OI)(CI)M"`). Die Ports 80 und 8080 darf auch dieses Konto öffnen,
- bei einem Upgrade setzt der Installer die Berechtigungen des Datenverzeichnisses neu und registriert die Aufgaben mit dem Dienstkonto; manuell ist nichts nötig,
- öffnet auf Wunsch die Windows-Firewall für TCP 80 (Cache-Server) und TCP 8080 (Web-Interface) im Domänen- und Privatnetz.

Stille Installation:

```
set WINCACHE_DB_PASSWORD=…
WinCache-Setup-<Version>.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DBHOST=db.firma.example /DBPORT=5432 /DBNAME=wincache /DBUSER=wincache /DBSSL=require
```

Das Kennwort steht in `WINCACHE_DB_PASSWORD` oder in einer Datei (`/DBPASSWORDFILE=<Datei>`, erste Zeile). Bei einem Update
(eingerichtete `database.json`) entfällt die Abfrage. Ohne Angaben im stillen Modus wird die Datenbank nicht eingerichtet und
`wincache.exe db-setup` muss von Hand ausgeführt werden.

Port 80 darf nicht durch IIS o. Ä. belegt sein. Bei der Deinstallation fragt der Installer, ob Cache und Zugangsdaten gelöscht
werden sollen (im stillen Modus bleiben sie erhalten). Die Datenbank selbst bleibt immer bestehen.

---

Weiter: [Ersteinrichtung und Clients](einrichtung.md) · [Übersicht](README.md)
