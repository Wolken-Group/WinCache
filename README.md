# WinCache

Ein einfacher Caching-Server für Microsoft-Inhalte (Windows-Updates, Treiber, Store-Apps, Office-Updates, Edge),
der sich für Windows-Clients wie ein Microsoft Connected Cache verhält – aber **ohne Azure-Abonnement, ohne
Registrierung und ohne Lizenzbindung** läuft. Geschrieben in Rust, ein einzelnes Programm, mit eingebautem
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

## Installation

Pakete gibt es unter [Releases](https://github.com/Wolken-Group/WinCache/releases). Jedes Release enthält
`wincache_<Version>_amd64.deb`, `WinCache-Setup-<Version>.exe` und `SHA256SUMS`.

### Linux (Debian, Ubuntu)

```
sudo apt install ./wincache_<Version>_amd64.deb
```

Das Paket legt den Benutzer `wincache` an, installiert und startet den systemd-Dienst `wincache` (Port 80 und 8080)
und aktiviert den Update-Helfer (`wincache-update.path`).

| | |
|---|---|
| Konfiguration | `/etc/wincache/wincache.toml` (bleibt bei Updates erhalten) |
| Daten, Cache, Admin-Token | `/var/lib/wincache` |
| Admin-Token anzeigen | `sudo cat /var/lib/wincache/admin-token` |
| Protokoll | `journalctl -u wincache` |
| Neustart nach Änderungen | `sudo systemctl restart wincache` |
| Deinstallieren | `sudo apt remove wincache` (behält Daten und Konfiguration), `sudo apt purge wincache` (löscht alles samt Cache) |

Liegt der Cache außerhalb von `/var/lib/wincache`, braucht der Dienst dort Schreibrechte:
`sudo systemctl edit wincache` → `[Service]` / `ReadWritePaths=/pfad/zum/cache`.

### Windows

`WinCache-Setup-<Version>.exe` als Administrator ausführen (stiller Modus: `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`).
Der Installer

- kopiert das Programm nach `C:\Program Files\WinCache`,
- legt `C:\ProgramData\WinCache` an (Konfiguration `wincache.toml`, Admin-Token, Cache, Protokoll `wincache.log`)
  und beschränkt den Zugriff auf SYSTEM und Administratoren,
- richtet die Aufgabe **WinCache** in der Aufgabenplanung ein (beim Systemstart, als `SYSTEM`, Neustart nach Fehlern, keine Zeitbegrenzung),
- öffnet auf Wunsch die Windows-Firewall für TCP 80 (Cache-Server) und TCP 8080 (Web-Interface) im Domänen- und Privatnetz.

Admin-Token: `C:\ProgramData\WinCache\admin-token` (als Administrator lesen).
Neustart nach Konfigurationsänderungen: `schtasks /End /TN WinCache` und `schtasks /Run /TN WinCache`.
Port 80 darf nicht durch IIS o. Ä. belegt sein. Bei der Deinstallation fragt der Installer, ob Cache und Einstellungen
gelöscht werden sollen (im stillen Modus bleiben sie erhalten).

## Konfiguration

Einstellungen stehen in einer TOML-Datei (`--config <Datei>`; sonst `wincache.toml` im Datenverzeichnis bzw.
`/etc/wincache/wincache.toml`, zuletzt im aktuellen Ordner). Die Schlüssel heißen wie die Optionen ohne `--`.
Rangfolge: **Kommandozeile > Konfigurationsdatei > Umgebungsvariable > Standardwert.**

```toml
data-dir = "/var/lib/wincache"
listen = "0.0.0.0:80"
admin-listen = "0.0.0.0:8080"
max-size-mb = 204800
allow-host = ["example.com"]
update-repo = "Wolken-Group/WinCache"
```

| Option | Standard | Bedeutung |
|---|---|---|
| `--config` | – | Konfigurationsdatei |
| `--listen` | `0.0.0.0:80` | Adresse des Cache-Servers (Clients erwarten Port 80) |
| `--admin-listen` | `0.0.0.0:8080` | Adresse des Web-Interfaces |
| `--no-admin` | – | Web-Interface abschalten |
| `--admin-token` | – | Token für Änderungen; ohne Angabe wird beim ersten Start eines erzeugt (`<data-dir>/admin-token`) |
| `--data-dir` | Windows `%ProgramData%\WinCache`, Linux `/var/lib/wincache` (sonst `./data`) | Einstellungen, Token, Updates |
| `--cache-dir` | `<data-dir>/cache` | Speicherort des Caches |
| `--log-file` | – (stderr) | Logdatei mit Rotation (5 MiB, 3 alte Dateien) |
| `--max-size-mb` | `102400` | Maximale Cachegröße (MiB), danach wird verdrängt |
| `--slice-kb` | `1024` | Größe der Teilstücke |
| `--max-age-days` | `30` | Objekte werden nach dieser Zeit neu geladen |
| `--allow-host` | – | Zusätzlich erlaubtes Host-Suffix (mehrfach möglich) |
| `--bypass-host` | – | Host, der nur durchgereicht und nie gecacht wird (mehrfach möglich) |
| `--upstream-scheme` | `http` | Protokoll zum Microsoft-Server (`http` oder `https`) |
| `--sweep-secs` | `600` | Intervall für Aufräumen und Verdrängen |
| `--update-repo` | `Wolken-Group/WinCache` | GitHub-Repository für Updates |
| `--update-token` | – | GitHub-Token (private Repositories, höheres API-Limit) |
| `--update-proxy` | – | Proxy für die Update-Abfrage (`http://Server:Port`, `direct` = ohne Proxy; leer = Systemeinstellung, `HTTPS_PROXY`). Auch im Web-Interface änderbar |
| `--update-api` | `https://api.github.com` | API-Adresse (GitHub Enterprise) |
| `--update-prereleases` | – | Auch Vorabversionen (Branch-Builds) anbieten |
| `--update-auto` | – | Neue Versionen automatisch installieren |
| `--update-check-hours` | `6` | Prüfintervall in Stunden (`0` = nie automatisch) |
| `--update-lock` | – | Repository, Token und Optionen im Web-Interface sperren |
| `--update-notify-only` | – | Updates nur anzeigen, nie installieren |

Umgebungsvariablen tragen den Präfix `WINCACHE_` (z. B. `WINCACHE_LISTEN`, `WINCACHE_DATA_DIR`, `WINCACHE_UPDATE_TOKEN`).
Proxys für den ausgehenden Verkehr werden über `HTTP_PROXY`/`HTTPS_PROXY` gelesen. Log-Stufe: `RUST_LOG=wincache=debug`.

Standardmäßig erlaubt: `*.delivery.mp.microsoft.com`, `*.windowsupdate.com`, `*.officecdn.microsoft.com`,
`*.officecdn.microsoft.com.edgesuite.net`, `*.cdn.office.net`, `*.static.microsoft`.
Immer durchgereicht (veränderlicher Inhalt): `ctldl.windowsupdate.com`.

## Web-Interface

`http://<cache-server>:8080/`

- **Übersicht:** eingesparter Internet-Traffic, Cache-Belegung, Trefferquote, laufende Downloads, Fehler,
  Verlauf der letzten 24 Stunden (mit Tabellenansicht), Hinweise zur Client-Einrichtung mit Funktionstest
- **Anfragen:** die letzten 300 Anfragen mit Client, Host, Pfad, Bereich und Ergebnis
- **Cache-Inhalt:** Objekte durchsuchen, einzeln löschen, jetzt aufräumen, Cache leeren
- **Einstellungen:** Updates (siehe unten) und die aktuelle Konfiguration (nur Anzeige)

Änderungen (Löschen, Leeren, Aufräumen, Update installieren, Update-Einstellungen) verlangen den Admin-Token; die Seite fragt danach.

## Updates über GitHub

WinCache prüft regelmäßig (Standard alle 6 Stunden) das neueste Release des konfigurierten Repositorys. Unter
*Einstellungen → Updates* sind installierte und neueste Version, Release-Notizen und die Buttons **Jetzt prüfen** und
**Update installieren** zu finden; ein Punkt am Reiter zeigt ein verfügbares Update.

**Repository und Zugriff ändern:** unter *Repository und Zugriff ändern* lassen sich Repository (`Besitzer/Name` oder
GitHub-URL), ein optionaler GitHub-Token, Vorabversionen und die automatische Installation einstellen. Diese Werte werden
im Datenverzeichnis gespeichert (`settings.json`) und haben Vorrang vor der Konfigurationsdatei. Der Token wird nie
angezeigt oder ausgeliefert und nur an den API-Host gesendet. Er ist nur für private Repositories oder ein höheres
API-Limit nötig (Leserecht auf *Contents* genügt). Mit `update-lock = true` ist das Ändern gesperrt, mit
`update-notify-only = true` wird nie installiert.

**Ablauf einer Installation:**

1. Das neueste Release wird abgefragt (mit Vorabversionen: die höchste Version unter allen Releases).
2. Passendes Paket: `wincache_*_amd64.deb` (Linux) bzw. `WinCache-Setup-*.exe` (Windows).
3. Das Paket wird geladen und gegen die **SHA-256-Summe in `SHA256SUMS`** desselben Releases geprüft. Fehlt die Datei oder
   stimmt die Summe nicht, wird nichts installiert.
4. **Linux:** WinCache legt das Paket als `/var/lib/wincache/updates/pending.deb` ab. Der systemd-Pfad-Dienst
   `wincache-update.path` startet daraufhin `/usr/lib/wincache/apply-update` (als root). Das Skript prüft, dass es ein Paket
   namens `wincache` ist, installiert es mit `dpkg -i` (Konfiguration bleibt) und startet den Dienst neu; das Ergebnis steht in
   `/var/lib/wincache-update/result.txt` und im Web-Interface, Details in `journalctl -u wincache-update`.
   **Windows:** WinCache startet den Installer über eine einmalige Aufgabe `WinCacheUpdate` (als `SYSTEM`, damit er das
   Beenden von WinCache überlebt) mit `/VERYSILENT`; Protokoll: `C:\ProgramData\WinCache\updates\update.log`.
5. Nach dem Neustart zeigt WinCache an, ob das Update übernommen wurde.

**Zertifikatsprüfung:** Die Update-Abfrage prüft das Zertifikat von GitHub gegen den Zertifikatsspeicher des Rechners und gegen
eingebaute Mozilla-Stammzertifikate. Schlägt die Prüfung fehl, zeigt die Fehlermeldung die Zertifikatskette, die der Server
tatsächlich sendet (Aussteller, Adresse der Verbindung), damit sich fehlende Stammzertifikate von einer Firewall oder einem Proxy
mit eigenem Zertifikat unterscheiden lassen.

Ohne `.deb`-Installation (z. B. Start aus dem Quelltext) fehlt der Helfer: Updates werden dann nur angezeigt.
Clients, die gerade vom Cache laden, setzen ihre Downloads nach dem kurzen Neustart per Range-Anfrage fort bzw. fallen auf das
Microsoft-CDN zurück.

### Sicherheit

- **Wer den Admin-Token hat, kann Software als root bzw. `SYSTEM` installieren lassen** (Repository ändern, Update auslösen).
  Der Token liegt in einer nur für den Dienst/Administratoren lesbaren Datei. Das Web-Interface spricht **HTTP ohne TLS**:
  Port 8080 per Firewall auf Administratoren beschränken, auf `127.0.0.1:8080` legen (`admin-listen`) und per SSH-Tunnel oder
  TLS-Reverse-Proxy erreichen, oder die Installation mit `update-notify-only` abschalten.
- Die SHA-256-Prüfung schützt vor beschädigten oder unvollständigen Downloads. Sie schützt **nicht**, wenn das Repository oder
  das GitHub-Konto kompromittiert wird (Paket und Prüfsumme kämen dann vom Angreifer). Eine Signaturprüfung gibt es bisher nicht;
  Download und API laufen über TLS.
- Der GitHub-Token liegt im Klartext in `settings.json` bzw. der Konfigurationsdatei, jeweils nur für Dienst und Administratoren lesbar.
  Ein Token mit minimalen Rechten (nur lesender Zugriff auf dieses Repository) verwenden.

## Releases und Build

`.github/workflows/build.yml` läuft bei jedem Push:

1. Format, Clippy, Unit-Tests, Integrationstests (Linux) bzw. Unit-Tests (Windows),
2. `.deb` (cargo-deb) und Windows-Installer (Inno Setup, `packaging/windows/wincache.iss`),
3. Veröffentlichung als Release mit `SHA256SUMS`.

Version: `MAJOR.MINOR` aus `Cargo.toml`, dazu die laufende Build-Nummer als Patch-Teil (`0.1.57`).

| Branch | Release | Tag |
|---|---|---|
| `main` | normales Release, wird von der Update-Funktion angeboten | `v0.1.57` |
| andere | Vorabversion (nur mit *Vorabversionen* sichtbar); die ältesten werden bis auf 10 gelöscht | `v0.1.58-<branch>` |

Pull Requests werden nur gebaut und getestet. Zusätzlich installieren zwei Testjobs die fertigen Pakete (deb mit systemd und
Update-Helfer; Windows-Installer mit Aufgabenplanung und Update-Aufruf); ihre Ergebnisse sind sichtbar, blockieren das Release aber nicht.

Standardmäßig laufen die Jobs auf GitHub-gehosteten Runnern (`ubuntu-22.04`, `windows-latest`). Eigene Runner lassen sich über
Repository-Variablen wählen: `RUNS_ON_LINUX` und `RUNS_ON_WINDOWS` (JSON, z. B. `["self-hosted","linux"]`). `KEEP_PRERELEASES`
ändert die Anzahl aufbewahrter Vorabversionen.

### Aus dem Quelltext bauen

Voraussetzung: Rust ab 1.80 (<https://rustup.rs>); unter Windows zusätzlich die Visual-Studio-Build-Tools (C++).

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

- Nur **HTTP**, kein TLS. Inhalte, die Microsoft nur per HTTPS ausliefert (z. B. Intune-Win32-Apps), gehen weiterhin direkt zum CDN.
- Keine Verwaltung im Azure-Portal, keine Registrierung beim Delivery-Optimization-Dienst: Clients werden per Richtlinie auf den Server gelenkt.
- Kein Microsoft-Support. Ändern sich Hostnamen oder Anforderungen von Microsoft, muss die Allowlist angepasst werden.
- Objekte werden nicht revalidiert, sondern gelten bis `--max-age-days` oder bis zur Verdrängung. Windows-Update-Inhalte sind unveränderlich; veränderliche Hosts gehören in die Bypass-Liste.
- Verlauf (24 Stunden) und Anfragenliste liegen nur im Arbeitsspeicher. Die Zugriffszeit für die Verdrängung wird höchstens alle 5 Minuten aktualisiert.
- Am Cache-Port gibt es keine Authentifizierung (wie beim Original); die Host-Allowlist verhindert, dass der Server als offener Proxy missbraucht wird.
- **Noch nicht gegen einen echten Windows-Client getestet.** Das Anfrageformat (`cacheHostOrigin`) stammt aus der Microsoft-Dokumentation; getestet wurde gegen einen eigenen Test-Ursprungsserver.

## Tests

`tests/run.sh` (Linux/macOS/WSL, benötigt Python 3) baut das Projekt, startet einen Range-fähigen Test-Ursprungsserver und
den Cache und führt zwei Suiten aus:

- `tests/test_cache.py`: Treffer und Nachladen, alle Range-Varianten, HEAD, parallele Downloads (Single-Flight), geändertes Ursprungsobjekt,
  Ablehnung fremder Hosts, Durchreichen, Admin-API samt Token-Schutz.
- `tests/test_update.py` (gegen `tests/mock_github.py`): neue Version erkennen, falsche/fehlende Prüfsumme, öffentliches und privates
  Repository mit Token (inkl. Weiterleitung), Token nur an den API-Host, Vorabversionen, Einstellungen ändern/sperren/speichern,
  automatische Installation, Konfigurationsdatei, Token- und Logdatei.

Zusätzlich: `cargo test` (Unit-Tests, u. a. Versionsvergleich, Konfigurationsdatei, Windows-Aufrufe des Updaters).

## Aufbau

```
src/main.rs      Start, Server-Schleifen
src/config.rs    Parameter, Konfigurationsdatei, Allowlist
src/setup.rs     Logdatei mit Rotation, Admin-Token-Datei
src/proxy.rs     Anfragebehandlung, Slice-Cache, Single-Flight, Durchreichen
src/store.rs     Ablage auf der Platte (Metadaten, Slices, Generationen)
src/evict.rs     Aufräumen, Verdrängung, Minuten-Verlauf
src/update.rs    Update über GitHub-Releases
src/admin.rs     Web-Interface und JSON-API
src/stats.rs     Zähler, Anfragenliste, Verlauf
web/index.html   Oberfläche (eine Datei, ohne externe Abhängigkeiten, im Programm eingebettet)
packaging/       .deb (systemd, Update-Helfer, Maintainer-Skripte) und Windows (Inno Setup, Aufgabenplanung)
```

---

© Wolken-Group – Entwickelt mit Claude
