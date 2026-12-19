# Web-Interface und Einstellungen

Alle Seiten des Web-Interfaces und alle Einstellungen.

![Einstellungen](images/einstellungen.png)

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


## Einstellungen

Alle Einstellungen werden ausschließlich im Web-Interface geändert, in PostgreSQL gespeichert und **ohne Neustart** übernommen
(Ausnahme: ein neuer Cache-Ordner). Jede Änderung steht im Audit-Protokoll.

| Bereich | Inhalt |
|---|---|
| Cache | Adresse des Cache-Servers (Standard `0.0.0.0:80`), Ordner, maximale Größe (Standard 100 GiB), Slice-Größe (1 MiB), Höchstalter (30 Tage), Aufräum-Intervall |
| Zugriff | erlaubte Hosts (Allowlist), immer durchgereichte Hosts, Protokoll zum Microsoft-Server |
| Leistung | gleichzeitige Verbindungen (4000, Empfehlungen je Hardware in [Leistung](leistung.md)), optional Limit je Client-Adresse (Standard 0 = aus), Zeitlimit beim Senden an Clients (120 s, 0 = aus), gleichzeitige Downloads vom Ursprung (128) |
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

---

Weiter: [HTTPS](https.md) · [Übersicht](README.md)
