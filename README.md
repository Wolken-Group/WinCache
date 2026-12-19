# WinCache

Ein einfacher Caching-Server für Microsoft-Inhalte (Windows-Updates, Treiber, Store-Apps, Office-Updates, Edge), der sich für
Windows-Clients wie ein Microsoft Connected Cache verhält, aber ohne Azure auskommt. Ein einzelnes Programm in Rust mit eingebautem
Web-Interface und Update-Funktion über GitHub-Releases, für Linux und Windows.

![Übersicht im Web-Interface](docs/images/uebersicht-hell.png)

<sub>Web-Interface im Einrichtungsmodus, Beispieldaten aus einem Testlauf mit einem lokalen Test-Ursprungsserver.</sub>

## Die wichtigsten Funktionen

- **Cache für Delivery Optimization:** Clients mit gesetzter Richtlinie `DOCacheHost` laden zuerst vom Cache; bei Ausfall fallen sie selbständig auf das Microsoft-CDN zurück.
- **Slices und Range-Anfragen:** Dateien werden in 1-MiB-Stücken geladen und gespeichert; Antworten sind range-fähig (`206`), auch während ein Download noch läuft.
- **Ein Download je Stück:** Parallele Anfragen für dasselbe Slice führen zu genau einem Abruf vom Internet.
- **Kein offener Proxy:** Nur Hosts aus einer Allowlist werden bedient.
- **Integrität:** SHA-256 je Slice, geprüft vor jeder Auslieferung; beschädigte Slices werden neu geladen.
- **Platzverwaltung:** Maximale Größe und Höchstalter einstellbar, Verdrängung nach LRU.
- **Web-Interface:** Übersicht, Clients, Quellen, Cache-Inhalt, Anfragen, Protokoll und alle Einstellungen; hell/dunkel, auch auf dem Telefon bedienbar.
- **Anmeldung über Active Directory** (LDAPS oder StartTLS) mit den Rollen Administrator und Betrachter.
- **HTTPS** für Web-Interface und optional den Cache-Port, Zertifikat per Upload, aus PEM-Dateien oder dem Windows-Zertifikatsspeicher, Erneuerung ohne Neustart.
- **Updates über GitHub-Releases** mit SHA-256-Prüfung und optionaler Signaturprüfung (Ed25519, RSA, ECDSA).
- **PostgreSQL** für Einstellungen, Statistik und Protokolle; Einstellungen gelten ohne Neustart und werden im Audit-Protokoll festgehalten.
- **Viele Clients gleichzeitig**: einstellbares Verbindungslimit, gemessene Grenzen und Empfehlungen je Hardware-Größe in [Leistung](docs/leistung.md).

## So funktioniert es

![Ablauf einer Anfrage](docs/images/architektur.svg)

Clients fragen den Cache-Server zuerst:

```
http://<cache-server>/<Pfad des Microsoft-CDN>?<Query>&cacheHostOrigin=<Microsoft-Host>
```

WinCache prüft den Host gegen die Allowlist, liefert vorhandene Slices von der Platte und lädt fehlende vom Microsoft-Server nach.

## Beispiele aus dem Web-Interface

| | |
|---|---|
| ![Clients](docs/images/clients.png) | ![Quellen](docs/images/quellen.png) |
| **Clients:** Anfragen, Trefferquote und Datenmenge je Client | **Quellen:** Hosts und meistgeladene Objekte |

![Dunkles Design](docs/images/uebersicht-dunkel.png)

## Schnellstart

Voraussetzung: PostgreSQL ab Version 14. Pakete gibt es unter [Releases](https://github.com/Wolken-Group/WinCache/releases).

**Linux (Debian, Ubuntu):**

```
sudo apt install postgresql
sudo apt install ./wincache_<Version>_amd64.deb
```

**Windows:** `WinCache-Setup-<Version>.exe` als Administrator ausführen; der Installer fragt die Datenbank ab und richtet den Dienst ein.

Danach das Web-Interface auf dem Server öffnen (`http://localhost:8080/`), unter *Einstellungen › Web-Interface und Anmeldung* die Domäne eintragen,
und auf den Clients die Richtlinie *Cache Server Hostname* (`DOCacheHost`) auf den Server setzen. Details: [Installation](docs/installation.md)
und [Einrichtung](docs/einrichtung.md).

## Dokumentation

Die [Dokumentation](docs/README.md) beschreibt den jeweils aktuellen Release:
[Installation](docs/installation.md) ·
[Einrichtung und Clients](docs/einrichtung.md) ·
[Einstellungen](docs/einstellungen.md) ·
[HTTPS](docs/https.md) ·
[Updates](docs/updates.md) ·
[Sicherheit](docs/sicherheit.md) ·
[Leistung](docs/leistung.md) ·
[Entwicklung](docs/entwicklung.md)

Änderungen stehen im [Änderungsprotokoll](CHANGELOG.md).

## Hinweis

WinCache wurde noch nicht gegen einen echten Windows-Client und kein echtes Active Directory getestet. Das Anfrageformat (`cacheHostOrigin`)
stammt aus der Microsoft-Dokumentation; getestet wurde gegen einen eigenen Test-Ursprungsserver und einen Nachbau des Active Directory.

## Lizenz

Copyright © 2026 Phillip Steffenhagen | bit-Systemberatung · Entwickelt mit Claude

Die Software ist **kostenlos nutzbar, auch kommerziell**, darf aber **nicht verkauft** werden. Verbindlich ist der Text in [`LICENSE`](LICENSE). Das ist keine Open-Source-Lizenz im Sinne der OSI, weil der Verkauf ausgeschlossen ist. PostgreSQL wird nicht mitgeliefert und steht unter eigener Lizenz.
