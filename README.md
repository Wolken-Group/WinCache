# WinCache

Ein einfacher Caching-Server für Microsoft-Inhalte (Windows-Updates, Treiber, Store-Apps, Office-Updates, Edge),
der sich für Windows-Clients wie ein Microsoft Connected Cache verhält. Geschrieben in Rust, ein einzelnes Programm, mit eingebautem
Web-Interface und einer Update-Funktion über GitHub-Releases.

## So funktioniert es

Clients, bei denen die Delivery-Optimization-Richtlinie *Cache Server Hostname* (`DOCacheHost`) gesetzt ist,
fragen den Cache-Server zuerst:

```
http://<cache-server>/<Pfad des Microsoft-CDN>?<Query>&cacheHostOrigin=<Microsoft-Host>
```

Der Server

1. prüft den Host (`cacheHostOrigin`) gegen eine **Allowlist** (kein offener Proxy),
2. lädt fehlende Teile in **Slices** (Standard 1 MiB, entspricht der Piece-Größe der Delivery Optimization) vom Microsoft-Server und speichert sie auf der Platte,
3. beantwortet Anfragen **range-fähig** (`206 Partial Content`), auch während ein Download noch läuft,
4. fasst **parallele Anfragen** für dasselbe Stück zusammen (nur ein Download vom Internet),
5. verdrängt bei Platzmangel die am längsten nicht genutzten Objekte (LRU).

Ist der Cache nicht erreichbar oder liefert einen Fehler, fällt der Client selbständig auf das Microsoft-CDN zurück.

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
- Upgrade einer bisherigen Installation (lief als `SYSTEM`): der Installer setzt die Berechtigungen des Datenverzeichnisses
  neu und registriert die Aufgaben mit dem neuen Konto; manuell ist nichts nötig,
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

## Ersteinrichtung (Einrichtungsmodus)

Solange keine Anmeldung eingerichtet ist, ist das Web-Interface **nur auf dem Server selbst** erreichbar
(`http://localhost:8080/`, mit Administratorrechten ohne Anmeldung; Zugriffe über einen anderen Namen oder von anderen Rechnern
werden abgewiesen). Dort unter *Einstellungen › Web-Interface und Anmeldung* Domäne, Domänencontroller und Verbindungsart eintragen,
„Verbindung testen“ und speichern. WinCache prüft die Verbindung vor dem Speichern, damit man sich nicht aussperrt. Danach
verlangt das Web-Interface von jedem die Anmeldung mit dem Domänenkonto.

## Anmeldung und Rollen

Der Browser schickt Benutzername und Kennwort an den Server, der sich damit am Domänencontroller anmeldet (das prüft das Kennwort),
Konto und Gruppen liest und eine Sitzung anlegt. Anmeldung als `name`, `name@firma.example` oder `FIRMA\name`.

| Rolle | Wer | Darf |
|---|---|---|
| Administrator | Standard: *Domänen-Admins* und *Organisations-Admins*; oder die Konten und Gruppen in der Liste „Administratoren“ | alles, auch Einstellungen, Cache leeren, Updates installieren |
| Betrachter | Konten und Gruppen in der Liste „Betrachter“ | Statistiken, Clients, Anfragen, Protokoll und Einstellungen ansehen, nichts ändern |

Wer in keiner Liste steht, bekommt keinen Zugriff. Verbindungsart *signiert* = LDAP auf Port 389 mit StartTLS, *ldaps* = Port 636.
Das Zertifikat des Domänencontrollers kann gegen den Zertifikatsspeicher des Servers geprüft werden (empfohlen, sobald das
Domänen-Zertifikat dort vertraut wird; ab Werk aus, damit die Einrichtung auch mit selbstsignierten Zertifikaten gelingt).

### Notausgänge

Falls man sich ausgesperrt hat (falsche Domäne, Domänencontroller weg, unbrauchbares Zertifikat), gibt es Startparameter, die nur
für den jeweiligen Lauf bzw. einmalig wirken. Sie brauchen Zugriff auf den Server, nicht auf das Web-Interface:

| Parameter | Wirkung |
|---|---|
| `--reset-login` | löscht die Anmeldeeinstellungen und beendet sich; danach gilt wieder der Einrichtungsmodus |
| `--admins 'FIRMA\name'` | das Konto bzw. die Gruppe ist in diesem Lauf zusätzlich Administrator (mehrfach möglich) |
| `--no-https` | HTTPS (Web-Interface und HTTPS-Port des Caches) ist in diesem Lauf abgeschaltet |
| `--admin-listen 127.0.0.1:8080` | Adresse des Web-Interfaces nur für diesen Lauf |

Weitere Parameter: `--data-dir` (Datenverzeichnis), `--database-url postgresql://…` bzw. `WINCACHE_DATABASE_URL` (überschreibt die
gespeicherten Zugangsdaten, z. B. in Containern) und `wincache db-setup` (siehe oben).

## Einstellungen

Alle Einstellungen werden ausschließlich im Web-Interface geändert, in PostgreSQL gespeichert und **ohne Neustart** übernommen
(Ausnahme: ein neuer Cache-Ordner). Jede Änderung steht im Audit-Protokoll.

| Bereich | Inhalt |
|---|---|
| Cache | Adresse des Cache-Servers (Standard `0.0.0.0:80`), Ordner, maximale Größe (Standard 100 GiB), Slice-Größe (1 MiB), Höchstalter (30 Tage), Aufräum-Intervall |
| Zugriff | erlaubte Hosts (Allowlist), immer durchgereichte Hosts, Protokoll zum Microsoft-Server |
| Leistung | gleichzeitige Verbindungen (4000), optional Limit je Client-Adresse (Standard 0 = aus), Zeitlimit beim Senden an Clients (120 s, 0 = aus), gleichzeitige Downloads vom Ursprung (128) |
| Statistik | Umfang des Anfrageprotokolls (aus, nur Fehler, alles außer Treffer, alles) und Aufbewahrung (Anfragen 7, Minutenwerte 30, Details 90, Protokoll 30 Tage) |
| Update | Repository, Token, Proxy, zusätzliche Zertifizierungsstelle, öffentlicher Schlüssel für die Signaturprüfung (optional), Prüfintervall, Vorabversionen, automatische Installation, „nur benachrichtigen“ |
| Web-Interface und Anmeldung | Adresse (Standard `0.0.0.0:8080`), HTTPS, Domäne und Domänencontroller, Rollenlisten, Sitzungsdauer, Anmeldung nur über HTTPS |
| HTTPS | Zertifikatsquelle (Web-Interface, PEM-Dateien, unter Windows der Zertifikatsspeicher des Computers), Zertifikat hochladen oder selbst signieren, HTTPS für das Web-Interface, zusätzlicher HTTPS-Port für den Cache |
| System | Neustart, Datenbank, Versionen |

Standardmäßig erlaubt: `*.delivery.mp.microsoft.com`, `*.windowsupdate.com`, `*.officecdn.microsoft.com`,
`*.officecdn.microsoft.com.edgesuite.net`, `*.cdn.office.net`, `*.static.microsoft`.
Immer durchgereicht (veränderlicher Inhalt): `ctldl.windowsupdate.com`.

Proxys für den ausgehenden Verkehr werden über `HTTP_PROXY`/`HTTPS_PROXY` gelesen (für die Update-Abfrage zusätzlich im Web-Interface
einstellbar). Log-Stufe: `RUST_LOG=wincache=debug`.

## Web-Interface

`http://<cache-server>:8080/` (bzw. `https://…`, siehe HTTPS). Hell/dunkel, auch auf dem Telefon bedienbar; jedes Diagramm hat eine
Tabellenansicht.

- **Übersicht:** eingesparter Internet-Traffic, Cache-Belegung, Trefferquote, aktuelle Raten, laufende Downloads, Fehler, Verlauf
  (1 Stunde bis 30 Tage), Hinweise zur Client-Einrichtung
- **Clients:** Anfragen, Trefferquote, ausgelieferte und eingesparte Datenmenge je Client (durchsuch- und sortierbar, auch bei Tausenden Clients)
- **Quellen:** Hosts, Häufigkeit und Datenmengen, meistgeladene Objekte
- **Cache-Inhalt:** Objekte durchsuchen, einzeln löschen, jetzt aufräumen, Cache leeren
- **Anfragen:** live (letzte 300) und aus der Datenbank (Filter nach Client, Host, Pfad, Ergebnis, Zeitraum)
- **Protokoll:** Meldungen und Audit-Protokoll (Anmeldungen, Änderungen) mit Suche
- **Einstellungen:** siehe oben

Änderungen verlangen die Rolle Administrator, außerdem einen eigenen Header und die Prüfung des Ursprungs (Schutz vor Cross-Site-Anfragen).

## HTTPS

Unter *Einstellungen › HTTPS* wird das Zertifikat bestimmt. Damit lassen sich

- das **Web-Interface** über HTTPS ausliefern (Port bleibt derselbe: WinCache erkennt TLS-Verbindungen selbst; Klartext vom Server
  selbst bleibt als Notweg möglich, Klartext von anderen Rechnern wird auf HTTPS umgeleitet),
- ein zusätzlicher **HTTPS-Port des Cache-Servers** öffnen (z. B. `0.0.0.0:443`), parallel zu HTTP.

Die Anmeldung kann auf HTTPS beschränkt werden. Das Cookie ist dann zusätzlich `Secure`. Delivery-Optimization-Clients nutzen
den Cache-Port per HTTP; HTTPS dort ist für Sonderfälle gedacht.

### Zertifikatsquelle

Die Einstellung *Zertifikatsquelle* legt fest, woher WinCache das Zertifikat bezieht. Es gibt immer genau ein aktives Zertifikat.

| Quelle | Beschreibung |
|---|---|
| **Web-Interface** (Standard) | Zertifikat (PEM oder PFX) im Web-Interface hochladen oder ein selbstsigniertes erzeugen. Es liegt in der Datenbank, der private Schlüssel verschlüsselt. Änderungen gelten sofort. |
| **PEM-Dateien** | Pfad der Zertifikatsdatei (Zertifikat, danach die Zwischenzertifikate, z. B. `fullchain.pem`) und der Schlüsseldatei (unverschlüsselt; leer = der Schlüssel steht in der Zertifikatsdatei). Linux und Windows. |
| **Windows-Zertifikatsspeicher** | Nur unter Windows: ein Zertifikat mit privatem Schlüssel aus *Eigene Zertifikate* des Computers (`LocalMachine\My`). |

Wird die Quelle gewechselt, lädt WinCache das Zertifikat vor dem Speichern und lehnt die Einstellung bei einem Fehler ab (fehlende Datei,
Schlüssel gehört nicht zum Zertifikat, Zertifikat nicht gefunden). Der Standard und alle bisherigen Zertifikate im Web-Interface bleiben unverändert;
ein dort hinterlegtes Zertifikat wird beim Wechsel zu einer anderen Quelle nicht gelöscht. Hochladen und Erzeugen ist nur bei der Quelle *Web-Interface* möglich.

**Erneuerung ohne Neustart:** Bei den Quellen *PEM-Dateien* und *Zertifikatsspeicher* prüft WinCache etwa alle 30 Sekunden, ob sich die Dateien
(Änderungszeit, Größe) bzw. das gewählte Zertifikat geändert haben (z. B. nach `certbot renew` oder einer Erneuerung durch die Zertifizierungsstelle), und
übernimmt das neue Zertifikat für neue Verbindungen. Schlägt das Laden fehl (Datei halb geschrieben, Schlüssel passt nicht), bleibt das bisherige Zertifikat in Betrieb;
der Fehler steht unter *HTTPS*. Steht ein Zertifikat beim Start nicht zur Verfügung, bleibt HTTPS aus (das Web-Interface läuft per HTTP weiter), bis es erscheint.

#### PEM-Dateien

- Es werden Zertifikate im PEM-Format und unverschlüsselte private Schlüssel (PKCS#8, RSA, EC) gelesen; RSA, ECDSA P-256/P-384 und Ed25519.
  Eine PFX-Datei lässt sich im Web-Interface hochladen.
- Die Pfade müssen vollständig sein (z. B. `/etc/ssl/wincache/fullchain.pem`, `C:\Zertifikate\cache.pem`). Dateien über 256 KiB werden abgelehnt.
- **Dateirechte (Linux/macOS):** Der Schlüssel (bzw. die Datei, die ihn enthält) darf für „Andere“ nicht lesbar oder schreibbar sein, sonst lehnt WinCache ihn ab
  (Meldung mit den aktuellen Rechten). Empfohlen sind `600` oder `640` mit der Gruppe des Dienstkontos, z. B.
  `chgrp wincache /etc/ssl/wincache/key.pem && chmod 640 /etc/ssl/wincache/key.pem`. Ist die Datei für die Gruppe schreibbar, erscheint eine Warnung.
  Das Konto `wincache` muss die Dateien (und deren Verzeichnisse) lesen können; bei Let's-Encrypt-Pfaden (`/etc/letsencrypt/live/...`) braucht es dafür
  eine Gruppenberechtigung auf `live` und `archive` oder einen Deploy-Hook, der die Dateien in ein eigenes Verzeichnis kopiert.
- **Windows:** WinCache läuft als Konto *Lokaler Dienst*. Die Dateien (vor allem der Schlüssel) sollten nur *Administratoren*, *SYSTEM* und *Lokaler Dienst* (Lesen)
  zugänglich sein, z. B. `icacls C:\Zertifikate /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-19:(OI)(CI)R`.
  Die Rechte prüft WinCache unter Windows nicht selbst.

#### Windows-Zertifikatsspeicher

Gewählt wird das Zertifikat über den **Fingerabdruck** (SHA-1 oder SHA-256, Leer- und Doppelpunkte sind egal) oder über einen **Namen**
(Common Name, DNS-Name im Zertifikat oder Teil des Inhabers; Groß-/Kleinschreibung egal). Bei einem Namen nimmt WinCache unter den gültigen Zertifikaten mit privatem Schlüssel
das mit dem spätesten Ablaufdatum, ein erneuertes Zertifikat wird also automatisch übernommen. Die Kette wird aus *Eigene Zertifikate* und *Zwischenzertifizierungsstellen*
des Computers aufgebaut (ohne Stammzertifikat). Unterstützt sind RSA (PSS und PKCS#1) und ECDSA P-256/P-384, auch mit **nicht exportierbarem Schlüssel**:
Der Schlüssel verlässt den Speicher nie, die Signatur beim TLS-Handshake erzeugt Windows (CNG).

**Zugriff auf den privaten Schlüssel:** Der Dienst läuft nicht als SYSTEM, sondern als *Lokaler Dienst* ohne Administratorrechte. Dieses Konto darf
den Schlüssel eines Computerzertifikats standardmäßig nicht lesen. Einmalig (und nach einer Erneuerung mit *neuem* Schlüssel erneut) als Administrator ausführen:

```powershell
& "C:\Program Files\WinCache\grant-cert-key.ps1" -Thumbprint A1B2C3D4...      # oder: -Subject cache.firma.example
```

Das Skript sucht die Schlüsseldatei des Zertifikats (CNG oder klassischer CSP), gibt dem Konto *Lokaler Dienst* ausschließlich **Leserecht** auf genau diese Datei und prüft das Ergebnis.
Fehlt das Recht, meldet WinCache beim Laden einen Hinweis auf dieses Skript. Schlüssel auf Smartcards oder in einem TPM mit eigenem Anbieter werden nicht unterstützt.
Wird das Zertifikat mit einem vorhandenen Schlüssel erneuert (gleiche Schlüsseldatei), ist kein weiterer Schritt nötig.

## Updates über GitHub

WinCache prüft regelmäßig (Standard alle 6 Stunden) das neueste Release des konfigurierten Repositorys. Unter
*Einstellungen → Updates* sind installierte und neueste Version, Release-Notizen und die Buttons **Jetzt prüfen** und
**Update installieren** zu finden; ein Punkt am Reiter zeigt ein verfügbares Update.

**Repository und Zugriff ändern:** unter *Einstellungen › Update* lassen sich Repository (`Besitzer/Name` oder GitHub-URL), ein
optionaler GitHub-Token, Proxy, eine zusätzliche Zertifizierungsstelle, Vorabversionen, die automatische Installation und
„nur benachrichtigen“ (es wird nie installiert) einstellen. Token und Proxy werden verschlüsselt in der Datenbank gespeichert,
nie angezeigt oder ausgeliefert, und der Token wird nur an den API-Host gesendet. Er ist nur für private Repositories oder ein
höheres API-Limit nötig (Leserecht auf *Contents* genügt).

**Ablauf einer Installation:**

1. Das neueste Release wird abgefragt (mit Vorabversionen: die höchste Version unter allen Releases).
2. Passendes Paket: `wincache_*_amd64.deb` (Linux) bzw. `WinCache-Setup-*.exe` (Windows).
3. Das Paket wird geladen und gegen die **SHA-256-Summe in `SHA256SUMS`** desselben Releases geprüft. Fehlt die Datei oder
   stimmt die Summe nicht, wird nichts installiert.
4. **Linux:** WinCache legt das Paket als `/var/lib/wincache/updates/pending.deb` ab. Der systemd-Pfad-Dienst
   `wincache-update.path` startet daraufhin `/usr/lib/wincache/apply-update` (als root). Das Skript prüft, dass es ein Paket
   namens `wincache` ist, installiert es mit `dpkg -i` (Konfiguration bleibt) und startet den Dienst neu; das Ergebnis steht in
   `/var/lib/wincache-update/result.txt` und im Web-Interface, Details in `journalctl -u wincache-update`.
   **Windows:** WinCache legt den Installer als `updates\setup.exe` ab und startet die bei der Installation angelegte Aufgabe
   `WinCacheUpdate` (als `SYSTEM`, ohne Auslöser; nur `LOKALER DIENST` und Administratoren dürfen sie starten). Sie führt
   `apply-update.ps1` aus dem Installationsverzeichnis aus: Der Installer wird in ein nur für SYSTEM und Administratoren
   zugängliches Verzeichnis verschoben und mit `/VERYSILENT` gestartet; Protokoll: `C:\ProgramData\WinCache\updates\update.log`.
   Der laufende Dienst selbst hat keine erhöhten Rechte.
5. Nach dem Neustart zeigt WinCache an, ob das Update übernommen wurde.

**Zertifikatsprüfung:** Die Update-Abfrage prüft das Zertifikat von GitHub gegen den Zertifikatsspeicher des Rechners und gegen
eingebaute Mozilla-Stammzertifikate. Schlägt die Prüfung fehl, zeigt die Fehlermeldung die Zertifikatskette, die der Server
tatsächlich sendet (Aussteller, Adresse der Verbindung), damit sich fehlende Stammzertifikate von einer Firewall oder einem Proxy
mit eigenem Zertifikat unterscheiden lassen.

**Zusätzliche Zertifizierungsstelle:** Fängt eine Firewall oder ein Proxy die Verbindung zu GitHub mit einem eigenen Zertifikat ab,
lässt sich dessen Stammzertifikat (PEM) unter *Update* eintragen; es gilt nur für die Update-Abfrage.

Ohne `.deb`-Installation (z. B. Start aus dem Quelltext) fehlt der Helfer: Updates werden dann nur angezeigt.
Clients, die gerade vom Cache laden, setzen ihre Downloads nach dem kurzen Neustart per Range-Anfrage fort bzw. fallen auf das
Microsoft-CDN zurück.

### Integrität der Cache-Objekte

Beim Ablegen berechnet WinCache für jeden Slice eine SHA-256-Summe (`sN.sum`) und prüft sie vor jeder Auslieferung. Weicht der
Inhalt ab (Plattenfehler, Manipulation), wird der Slice verworfen und neu vom Ursprung geladen. Liefert der Ursprung für die Antwort
eine eindeutig zuordenbare MD5 (`Content-MD5` bei vollständigen Antworten, `x-ms-blob-content-md5` bei Objekten in einem Slice), wird
sie beim Laden geprüft; bei Abweichung wird nichts abgelegt. Slices aus älteren Versionen erhalten ihre Summe beim ersten Lesen.

### Sicherheit

- **Wer Administrator ist, kann Software als root bzw. `SYSTEM` installieren lassen** (nur der Update-Schritt läuft erhöht; der Dienst selbst läuft unter Linux als Benutzer `wincache`, unter Windows als `LOKALER DIENST`) (Repository ändern, Update auslösen). Die
  Rolle ist deshalb auf Domänen-Admins begrenzt, sofern man keine eigene Liste einträgt. Das Web-Interface sollte per Firewall nur
  Administratoren erreichbar sein und HTTPS nutzen; wer nur Zahlen sehen soll, wird Betrachter. Mit „nur benachrichtigen“ lässt sich die
  Installation ganz abschalten.
- Anmeldung: Kennwörter werden nie gespeichert oder protokolliert; nach dem Anmelden gilt ein zufälliges Sitzungstoken (Cookie `WCSitzung`: HttpOnly,
  SameSite=Strict, bei HTTPS Secure; der Server behält nur dessen SHA-256-Wert). Sitzungen liegen im Speicher und enden nach
  60 Minuten Ruhe bzw. 12 Stunden (einstellbar) und bei jedem Neustart. Nach 5 Fehlversuchen wird das Konto 5 Minuten gesperrt, je
  Absender-Adresse gibt es zusätzlich ein Limit; das Verzeichnis entscheidet, wer angemeldet ist (zweite Anmeldung mit dem gefundenen DN).
- Schreibende Anfragen brauchen einen eigenen Header und einen passenden Ursprung (Schutz vor Cross-Site-Anfragen). Die Seite
  erlaubt weder Inline-Skripte noch fremde Quellen (Content-Security-Policy), und es gibt kein HSTS (bei selbstsignierten Zertifikaten
  würde es Browser aussperren).
- GitHub-Token, Update-Proxy, der private Schlüssel des HTTPS-Zertifikats und das Datenbank-Kennwort sind mit AES-256-GCM verschlüsselt; der Schlüssel
  (`secret.key`) liegt im Datenverzeichnis, nur für den Dienst bzw. Administratoren lesbar. Ein Datenbank-Dump allein verrät sie nicht.
- Die SHA-256-Prüfung schützt vor beschädigten oder unvollständigen Downloads. Sie schützt **nicht**, wenn das Repository oder
  das GitHub-Konto kompromittiert wird (Paket und Prüfsumme kämen dann vom Angreifer). Dagegen hilft die **optionale
  Signaturprüfung** (siehe unten); Download und API laufen über TLS. Für den Token einen mit minimalen Rechten (nur lesend, nur dieses Repository) verwenden.

## Leistung

Ausgelegt für Netze mit rund 3000 Clients: asynchrone Ein-/Ausgabe, Verbindungslimit und große Listen-Warteschlange, ein einziger
Download vom Ursprung je Slice, Statistik über einen begrenzten Puffer und gebündelte Schreibvorgänge in die Datenbank (alle 5 Sekunden), vorberechnete
Stunden- und Tageswerte für die Auswertung, seitenweise Listen. Gemessen mit einem Release-Build auf einem Rechner mit nur 2 Kernen (der
Last-Erzeuger lief auf demselben Rechner):

- 3000 gleichzeitige Verbindungen, 60 000 Anfragen auf eine gecachte Datei in 7 s (rund 8 600 Anfragen/s, 860 MB/s), p95 unter 0,5 s, keine Fehler;
- 3000 Clients fragen dasselbe neue Slice an: genau **eine** Anfrage zum Ursprung;
- Web-Interface unter dieser Last: Übersicht 1–7 ms, Verlauf höchstens 100 ms, Clientliste höchstens 65 ms;
- Speicherbedarf rund 400–500 MB bei 3000 Clients.

Echte Netze mit anderer Hardware, Platte und Anbindung liefern andere Zahlen; die Messung zeigt, dass der Server selbst nicht der Engpass ist.

## Releases und Build

`.github/workflows/build.yml` läuft bei jedem Push:

1. Format, Clippy, Unit-Tests, Integrationstests mit PostgreSQL (Linux) bzw. Unit-Tests (Windows),
2. `.deb` (cargo-deb) und Windows-Installer (Inno Setup, `packaging/windows/wincache.iss`),
3. Veröffentlichung als Release mit `SHA256SUMS`.

Version: `MAJOR.MINOR` aus `Cargo.toml`, dazu die laufende Build-Nummer als Patch-Teil (`0.1.57`).

| Branch | Release | Tag |
|---|---|---|
| `main` | normales Release, wird von der Update-Funktion angeboten | `v0.1.57` |
| andere | Vorabversion (nur mit *Vorabversionen* sichtbar); die ältesten werden bis auf 10 gelöscht | `v0.1.58-<branch>` |

Pull Requests werden nur gebaut und getestet. Zusätzlich installieren zwei Testjobs die fertigen Pakete samt PostgreSQL (deb mit
systemd, lokaler Datenbank und Update-Helfer; Windows-Installer mit Datenbank-Parametern, Aufgabenplanung, Neustart über das
Web-Interface und Update-Aufruf); ihre Ergebnisse sind sichtbar, blockieren das Release aber nicht.

Standardmäßig laufen die Jobs auf GitHub-gehosteten Runnern (`ubuntu-22.04`, `windows-latest`). Eigene Runner lassen sich über
Repository-Variablen wählen: `RUNS_ON_LINUX` und `RUNS_ON_WINDOWS` (JSON, z. B. `["self-hosted","linux"]`). `KEEP_PRERELEASES`
ändert die Anzahl aufbewahrter Vorabversionen.

### Signierte Updates (optional)

Ohne weitere Einrichtung prüft WinCache nur die SHA-256-Prüfsumme. Wer dem Repository bzw. GitHub nicht allein vertrauen will, kann
Updates zusätzlich signieren lassen (abgetrennte Signatur über `SHA256SUMS`). Die Schlüsselart ist frei wählbar; WinCache leitet das
Verfahren aus dem hinterlegten öffentlichen Schlüssel ab:

| Schlüssel | Verfahren |
|---|---|
| Ed25519 | Ed25519 |
| RSA (ab 2048 Bit) | RSASSA-PKCS1-v1_5 mit SHA-256 |
| ECDSA P-256 | ECDSA mit SHA-256 (DER-Signatur) |
| ECDSA P-384 | ECDSA mit SHA-384 (DER-Signatur) |

1. Schlüsselpaar erzeugen, z. B. `openssl genpkey -algorithm ed25519 -out update-signing.pem` (oder `-algorithm RSA -pkeyopt rsa_keygen_bits:3072`,
   `-algorithm EC -pkeyopt ec_paramgen_curve:P-256`) und den öffentlichen Teil mit `openssl pkey -in update-signing.pem -pubout` ausgeben.
2. Den **privaten** Schlüssel als Repository-Secret `UPDATE_SIGNING_KEY` hinterlegen. Der Release-Schritt (`packaging/sign-release.sh`)
   erkennt die Schlüsselart, signiert `SHA256SUMS` und veröffentlicht `SHA256SUMS.sig` (Base64). Ohne das Secret wird nicht signiert, der Build läuft normal durch.
3. Den **öffentlichen** Schlüssel (PEM, `BEGIN PUBLIC KEY`) in WinCache unter *Einstellungen › Update* eintragen. WinCache prüft ihn beim Speichern
   (unbekannte Art, zu kleiner RSA-Schlüssel oder nicht unterstützte Kurve werden abgelehnt).

Ist ein Schlüssel hinterlegt, installiert WinCache nur noch Releases mit gültiger `SHA256SUMS.sig`; fehlt die Signatur oder passt sie nicht,
wird das Update abgelehnt (Meldung im Web-Interface). Ist kein Schlüssel hinterlegt, verhält sich der Updater wie bisher. Releases, die vor
dem Einrichten ohne Signatur gebaut wurden, lassen sich dann nicht mehr einspielen – den Schlüssel erst eintragen, wenn ein signiertes Release
vorliegt. Die GitHub Actions im Build sind auf Commit-SHAs festgelegt (Dependabot aktualisiert sie).

### Aus dem Quelltext bauen

Voraussetzung: Rust ab 1.80 (<https://rustup.rs>); unter Windows zusätzlich die Visual-Studio-Build-Tools (C++). Zum Starten ein PostgreSQL ab 14:
`wincache --data-dir ./data db-setup --host localhost --database wincache --user wincache`, danach `wincache --data-dir ./data --admin-listen 127.0.0.1:8080`.

```
cargo build --release          # Ergebnis: target/release/wincache (bzw. wincache.exe)
WINCACHE_VERSION=1.2.3 cargo build --release   # Version von Hand setzen
cargo install cargo-deb && cargo deb           # .deb nach target/debian
ISCC /DAppVersion=1.2.3 /DAppVersionNumeric=1.2.3.0 packaging\windows\wincache.iss   # Installer nach dist\
```

## Clients einrichten

Richtlinie *Computerkonfiguration → Administrative Vorlagen → Windows-Komponenten → Übermittlungsoptimierung →
Cachservername* (englisch *Cache Server Hostname*, `DOCacheHost`) auf Name oder IP des Servers setzen
(Intune: *Delivery Optimization → Cache server host names*). Den Download-Modus nicht auf 100 (Bypass) stellen.

Funktionstest (muss mit HTTP 200 antworten):

```
http://<cache-server>/filestreamingservice/files/7bc846e0-af9c-49be-a03d-bb04428c9bb5/Microsoft.png?cacheHostOrigin=dl.delivery.mp.microsoft.com
```

Prüfung am Client: `Get-DeliveryOptimizationStatus` bzw. `Get-DeliveryOptimizationLog` – Downloads vom Cache-Server
erscheinen dort als Quelle „CacheHost“. Im Web-Interface erscheinen die Anfragen unter *Anfragen*.

## Unterschiede zum Microsoft Connected Cache

- Clients laden per **HTTP** vom Cache (optional zusätzlich ein HTTPS-Port). Inhalte, die Microsoft nur per HTTPS ausliefert (z. B. Intune-Win32-Apps), gehen weiterhin direkt zum CDN.
- Keine Verwaltung im Azure-Portal, keine Registrierung beim Delivery-Optimization-Dienst: Clients werden per Richtlinie auf den Server gelenkt.
- Kein Microsoft-Support. Ändern sich Hostnamen oder Anforderungen von Microsoft, muss die Allowlist angepasst werden.
- Objekte werden nicht revalidiert, sondern gelten bis zum eingestellten Höchstalter oder bis zur Verdrängung. Windows-Update-Inhalte sind unveränderlich; veränderliche Hosts gehören in die Bypass-Liste. Die Zugriffszeit für die Verdrängung wird höchstens alle 5 Minuten aktualisiert.
- Am Cache-Port gibt es keine Authentifizierung (wie beim Original); die Host-Allowlist verhindert, dass der Server als offener Proxy missbraucht wird.
- Statistiken und Protokolle stehen in PostgreSQL und bleiben bei einem Neustart erhalten; fällt die Datenbank im Betrieb aus, läuft der Cache weiter und die Statistik wird zwischengepuffert, bis sie wieder da ist (der Puffer ist begrenzt, älterer Rückstand wird verworfen). Beim Start wartet WinCache bis zu 2 Minuten auf die Datenbank.
- **Noch nicht gegen einen echten Windows-Client und kein echtes Active Directory getestet.** Das Anfrageformat (`cacheHostOrigin`) stammt aus der Microsoft-Dokumentation; getestet wurde gegen einen eigenen Test-Ursprungsserver und einen Nachbau des Active Directory (LDAPS und StartTLS).

## Tests

`tests/run.sh` (Linux/macOS/WSL, benötigt Python 3, `psql` und einen PostgreSQL-Server mit einem Benutzer, der Datenbanken anlegen darf;
Verbindung über `WINCACHE_TEST_PG=postgresql://Benutzer:Kennwort@127.0.0.1:5432/postgres`) baut das Projekt und führt vier Suiten aus.
Jede Testinstanz bekommt eine eigene Datenbank, die danach gelöscht wird; nur selbst gestartete Prozesse werden beendet.

- `tests/test_cache.py`: Treffer und Nachladen, alle Range-Varianten, HEAD, parallele Downloads (Single-Flight), geändertes Ursprungsobjekt,
  Ablehnung fremder Hosts, Durchreichen, Web-API (Übersicht, Cache-Inhalt, Löschen, Schreibschutz), Einstellungen im laufenden Betrieb,
  Statistik aus PostgreSQL.
- `tests/test_auth.py` (gegen `tests/mock_ldap.py`, einen Nachbau des Active Directory): Einrichtungsmodus, Verbindungstest, Anmeldung per
  LDAPS und StartTLS, Rollen, Sperre nach Fehlversuchen, Schreibschutz, Abmelden, Protokoll, Notausgänge `--admins` und `--reset-login`.
- `tests/test_https.py`: Zertifikat erzeugen, HTTPS-Port des Caches, Web-Interface über HTTPS, Cookie-Flags, `--no-https`, Zertifikat aus PEM-Dateien
  (Rechteprüfung, Fehler, Erneuerung ohne Neustart, Zurück auf den Standard).
- `tests/test_update.py` (gegen `tests/mock_github.py`): neue Version erkennen, falsche/fehlende Prüfsumme, öffentliches und privates
  Repository mit Token (inkl. Weiterleitung), Token nur an den API-Host, Vorabversionen, Einstellungen speichern, Proxy, zusätzliche
  Zertifizierungsstelle, Zertifikatsfehler, automatische Installation.

Zusätzlich: `cargo test` (Unit-Tests, brauchen keine Datenbank; u. a. TLS-Handshake mit Zertifikat aus Dateien, Auswahl im Zertifikatsspeicher). In der Windows-CI werden
zusätzlich Zertifikate (CNG und klassischer CSP, RSA und ECDSA, nicht exportierbar) im Speicher des Computers angelegt, `grant-cert-key.ps1` ausgeführt und
der Handshake als Konto *Lokaler Dienst* geprüft.

## Aufbau

```
src/main.rs      Start, db-setup, Notausgänge
src/config.rs    Start-Parameter
src/settings.rs  Einstellungen (PostgreSQL), Prüfung, Übernahme im laufenden Betrieb
src/db.rs        Verbindungspool, Schema und Migrationen, verschlüsselte Zugangsdaten
src/crypto.rs    Verschlüsselung der Geheimnisse (AES-256-GCM)
src/server.rs    Listener (HTTP/HTTPS auf demselben Port, Verbindungslimit)
src/proxy.rs     Anfragebehandlung, Slice-Cache, Single-Flight, Durchreichen
src/store.rs     Ablage auf der Platte (Metadaten, Slices, Generationen)
src/evict.rs     Aufräumen und Verdrängung
src/metrics.rs   Zähler, Puffer, Auswertung in PostgreSQL
src/statsq.rs    Abfragen für Verlauf, Clients, Quellen, Anfragen, Protokoll
src/applog.rs    Protokoll in die Datenbank
src/auth.rs      Anmeldung über Active Directory, Sitzungen, Rollen
src/tls.rs       Zertifikate (Upload, selbstsigniert, PEM-Dateien, Auswahl im Windows-Speicher, Neuladen)
src/winstore.rs  Windows-Zertifikatsspeicher (CNG-Signatur, Schlüssel bleibt im Speicher)
src/admin.rs     Web-Interface und JSON-API
src/update.rs    Update über GitHub-Releases
src/certdiag.rs  Anzeige der Zertifikatskette bei TLS-Fehlern
web/             Oberfläche (index.html, app.js, style.css; ohne externe Abhängigkeiten, im Programm eingebettet)
packaging/       .deb (systemd, Update-Helfer, Maintainer-Skripte) und Windows (Inno Setup, Aufgabenplanung)
tests/           Integrationstests und Mock-Server
```

## Lizenz

Copyright © 2026 Phillip Steffenhagen | bit-Systemberatung

Die Software ist **kostenlos nutzbar, auch kommerziell**, darf aber **nicht verkauft** werden. Verbindlich ist der Text in [`LICENSE`](LICENSE). Das ist keine Open-Source-Lizenz im Sinne der OSI, weil der Verkauf ausgeschlossen ist. PostgreSQL wird nicht mitgeliefert und steht unter eigener Lizenz.
