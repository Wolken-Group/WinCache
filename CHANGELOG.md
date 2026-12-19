# Änderungsprotokoll

Alle wichtigen Änderungen an WinCache stehen in dieser Datei, die neueste zuerst. Die Dokumentation in [`docs/`](docs/README.md)
beschreibt immer nur den aktuellen Stand; was sich wann geändert hat, steht hier.

Die Versionsnummer setzt sich aus `MAJOR.MINOR` in `Cargo.toml` und der laufenden Build-Nummer zusammen. Einträge sind deshalb nach Datum gegliedert.

## 2026-12-19

### Neu
- **Maximale Anzahl gleichzeitiger Clients** gemessen und dokumentiert, mit Empfehlungen je Hardware-Größe ([Leistung](docs/leistung.md)). Neuer Lasttest-Abschnitt `grenzen` (`tests/load.py`), neuer Test für das Verbindungslimit in `tests/test_robust.py`.
- Optionale **Signaturprüfung für Updates**: `SHA256SUMS` wird im Release signiert (`SHA256SUMS.sig`), WinCache installiert dann nur noch signierte Releases.
  Die Schlüsselart ist frei wählbar (Ed25519, RSA ab 2048 Bit, ECDSA P-256/P-384).
- Einstellung **Limit je Client-Adresse** und **Zeitlimit beim Senden** an Clients.
- Lasttest-Skript (`tests/load.py`) und weitere Tests für Robustheit, Eingabevalidierung und Plattenfehler.

### Sicherheit
- GitHub Actions im Build sind auf Commit-SHAs festgelegt; Dependabot und eine wöchentliche Abhängigkeitsprüfung (`cargo audit`) sind eingerichtet.
- Variablen werden in der CI nicht mehr in die Shell eingesetzt.

## 2026-12-18

### Neu
- **HTTPS-Zertifikat aus PEM-Dateien oder dem Windows-Zertifikatsspeicher**, auch mit nicht exportierbarem Schlüssel (Signatur über CNG).
  Erneuerte Zertifikate werden ohne Neustart übernommen. Hilfsskript `grant-cert-key.ps1` für den Schlüsselzugriff des Dienstkontos.
- **Windows-Überwacher** (`--supervise`): startet WinCache nach einem im Web-Interface angeforderten Neustart und nach Abstürzen selbst neu.
- **Integritätsprüfung der Cache-Objekte:** SHA-256 je Slice beim Ablegen, Prüfung vor der Auslieferung; MD5-Header des Ursprungs werden ausgewertet.
- **PostgreSQL** für Einstellungen, Statistik und Protokolle; Einstellungen im Web-Interface, erweiterte Statistik, Anmeldung über Active Directory
  (LDAPS, StartTLS) mit Rollen *Administrator* und *Betrachter*, HTTPS für Web-Interface und Cache.
- Update: Mozilla-Stammzertifikate eingebaut, Anzeige der Zertifikatskette bei Prüffehlern, Fehlerursache und Proxy-Einstellung, Slice-Größe 1 MiB.
- Installer: Datenbankkennwort per Umgebungsvariable oder Kennwortdatei.
- Lizenzbedingungen (`LICENSE`) in Installer, `.deb`-Paket und README.

### Geändert
- Der Windows-Dienst läuft als *Lokaler Dienst* statt als `SYSTEM`; Updates installiert eine getrennte, nur dafür vorgesehene Aufgabe als `SYSTEM`.
- Die Slice-Prüfsumme wird nur noch alle 6 Stunden statt bei jedem Zugriff geprüft; größere Lesepuffer (512 KiB).
- Der Aufräumlauf macht nur noch einen Durchlauf über die Platte statt drei.
- Bei voller Platte liefert der Cache direkt vom Ursprung, statt mit 502 zu antworten.
- Refactoring: gemeinsame Hilfsfunktionen, Clippy-Meldungen bereinigt.

### Sicherheit
- Weiterleitungen eingeschränkt, Header und systemd-Dienst gehärtet.

### Behoben
- Single-Flight-Einträge werden auch bei abgebrochenen Anfragen freigegeben.
- Zertifikatsdatei: Verzeichnisse werden auch unter Windows als solche gemeldet.
- Mehrere Korrekturen an der CI (Update-Test unter Windows, Prüfschritte, Test des Zertifikatsspeichers).

### Erstveröffentlichung
- Caching-Server für Microsoft-Inhalte ohne Azure: Slices, Range-Anfragen, Zusammenfassen paralleler Anfragen, Host-Allowlist,
  LRU-Verdrängung, Web-Interface, Update über GitHub-Releases, `.deb`-Paket und Windows-Installer.
