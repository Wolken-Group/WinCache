# Entwicklung, Build und Tests

Aufbau des Quelltexts, Build, Release-Ablauf und Tests.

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


## Aus dem Quelltext bauen

Voraussetzung: Rust ab 1.80 (<https://rustup.rs>); unter Windows zusätzlich die Visual-Studio-Build-Tools (C++). Zum Starten ein PostgreSQL ab 14:
`wincache --data-dir ./data db-setup --host localhost --database wincache --user wincache`, danach `wincache --data-dir ./data --admin-listen 127.0.0.1:8080`.

```
cargo build --release          # Ergebnis: target/release/wincache (bzw. wincache.exe)
WINCACHE_VERSION=1.2.3 cargo build --release   # Version von Hand setzen
cargo install cargo-deb && cargo deb           # .deb nach target/debian
ISCC /DAppVersion=1.2.3 /DAppVersionNumeric=1.2.3.0 packaging\windows\wincache.iss   # Installer nach dist\
```


## Releases und Build

`.github/workflows/build.yml` läuft bei jedem Push:

1. Format, Clippy, Unit-Tests, Integrationstests mit PostgreSQL (Linux) bzw. Unit-Tests (Windows),
2. `.deb` (cargo-deb) und Windows-Installer (Inno Setup, `packaging/windows/wincache.iss`),
3. Veröffentlichung als Release mit `SHA256SUMS`.

Version: `MAJOR.MINOR` aus `Cargo.toml`, dazu die laufende Build-Nummer als Patch-Teil (z. B. `0.1.N`).

| Branch | Release | Tag |
|---|---|---|
| `main` | normales Release, wird von der Update-Funktion angeboten | `v0.1.N` |
| andere | Vorabversion (nur mit *Vorabversionen* sichtbar); die ältesten werden bis auf 10 gelöscht | `v0.1.N-<branch>` |

Pull Requests werden nur gebaut und getestet. Zusätzlich installieren zwei Testjobs die fertigen Pakete samt PostgreSQL (deb mit
systemd, lokaler Datenbank und Update-Helfer; Windows-Installer mit Datenbank-Parametern, Aufgabenplanung, Neustart über das
Web-Interface und Update-Aufruf); ihre Ergebnisse sind sichtbar, blockieren das Release aber nicht.

Standardmäßig laufen die Jobs auf GitHub-gehosteten Runnern (`ubuntu-22.04`, `windows-latest`). Eigene Runner lassen sich über
Repository-Variablen wählen: `RUNS_ON_LINUX` und `RUNS_ON_WINDOWS` (JSON, z. B. `["self-hosted","linux"]`). `KEEP_PRERELEASES`
ändert die Anzahl aufbewahrter Vorabversionen.


## Tests

`tests/run.sh` (Linux/macOS/WSL, benötigt Python 3, `psql` und einen PostgreSQL-Server mit einem Benutzer, der Datenbanken anlegen darf;
Verbindung über `WINCACHE_TEST_PG=postgresql://Benutzer:Kennwort@127.0.0.1:5432/postgres`) baut das Projekt und führt die Suiten aus.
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

- `tests/test_supervise.py`: Überwacher (`--supervise`), Neustart nach Absturz und angefordertem Neustart.
- `tests/test_disk.py` und `tests/test_robust.py`: Plattenfehler (volle Platte: Auslieferung direkt vom Ursprung), Robustheit und Eingabevalidierung am Cache-Port.
- `tests/test_sign_script.sh`: Signieren von `SHA256SUMS` für alle unterstützten Schlüsselarten.
- `tests/load.py`: Lasttest (Treffer, Range, kalter Start, viele Verbindungen, Plattenfehler); braucht das Werkzeug `oha`, dient dem Vergleich, nicht als Pass/Fail.

Zusätzlich: `cargo test` (Unit-Tests, brauchen keine Datenbank; u. a. TLS-Handshake mit Zertifikat aus Dateien, Auswahl im Zertifikatsspeicher). In der Windows-CI werden
zusätzlich Zertifikate (CNG und klassischer CSP, RSA und ECDSA, nicht exportierbar) im Speicher des Computers angelegt, `grant-cert-key.ps1` ausgeführt und
der Handshake als Konto *Lokaler Dienst* geprüft.

---

Zurück zur [Übersicht](README.md)
