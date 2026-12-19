# Leistung

Auslegung und Messwerte.

## Durchsatz

Asynchrone Ein-/Ausgabe, Verbindungslimit und große Listen-Warteschlange, ein einziger Download vom Ursprung je Slice, Statistik über
einen begrenzten Puffer und gebündelte Schreibvorgänge in die Datenbank (alle 5 Sekunden), vorberechnete Stunden- und Tageswerte,
seitenweise Listen. Gemessen mit einem Release-Build (4 Kerne, 16 GB RAM, Last-Erzeuger `oha` auf demselben Rechner, `tests/load.py`):

- 1000 gleichzeitige Verbindungen, Treffer auf eine 100-KB-Datei: rund 14 000 Anfragen/s (1,4 GB/s), p99 unter 120 ms, keine Fehler; bei 2500 Verbindungen rund 13 400 Anfragen/s, p99 unter 320 ms;
- 200 Clients fragen gleichzeitig dasselbe neue Objekt an: genau **eine** Anfrage zum Ursprung;
- Verbindungen über dem Limit werden abgewiesen und gezählt, die Verwaltungsoberfläche bleibt erreichbar, danach ist der Server sofort wieder normal erreichbar.

## Maximale Anzahl gleichzeitiger Clients

Die Obergrenze bestimmen vor allem das Verbindungslimit (Einstellung „Maximale gleichzeitige Verbindungen“, Standard 4000, erlaubt 100–100 000),
die Zahl offener Dateien des Betriebssystems und der Arbeitsspeicher. Eine Verbindung ist ein Client; Windows-Clients halten nur während eines Downloads Verbindungen offen.

Gemessen (Linux, `python3 -I tests/load.py grenzen`, Limit 100 000, Dateilimit des Test-Rechners 20 000):

| Gleichzeitig offene Verbindungen | RAM des Prozesses | je Verbindung |
|---|---|---|
| 0 (Ausgangswert) | 12 MB | – |
| 1 000 | 26 MB | rund 14 KB |
| 5 000 | 82 MB | rund 14 KB |
| 10 000 | 152 MB | rund 14 KB |
| 19 000 | 291 MB | rund 14 KB |

Alle Stufen blieben ansprechbar (neue Anfragen wurden bedient). Dort lag die Grenze am Dateilimit des Test-Rechners (20 000), nicht am Server;
darüber wurde nicht gemessen. Bei aktiver Übertragung (100-KB-Treffer, 1000 bis 2500 Verbindungen mit voller Last) wuchs der Speicher um rund 60 KB je zusätzlicher Verbindung;
als Planwert für Übertragungen mit großen Dateien gelten **rund 130 KB je aktiver Verbindung** (Messung unter Last, Puffer für Senden und Lesen).
Jede Verbindung belegt zusätzlich eine offene Datei (Dateideskriptor); unter Linux hebt der Dienst das Limit selbst bis zum Höchstwert an
(die mitgelieferte systemd-Einheit setzt 65 536), also sind etwa 60 000 gleichzeitige Verbindungen die praktische Obergrenze je Prozess. Unter Windows wurde nicht gemessen.

## Empfehlungen je Hardware

Die Werte sind **Schätzungen**, abgeleitet aus den obigen Messungen (RAM: Grundbedarf plus 130 KB je aktiver Verbindung, zusätzlich Platz für den Dateisystem-Cache; Durchsatz: Platte und Netzwerk sind meist früher am Limit als die CPU). Gleichzeitig aktive Downloads sind in der Praxis nur ein Bruchteil aller Clients.

| Größe | Hardware (Richtwert) | Verbindungslimit | Gleichzeitige Clients (Schätzung) |
|---|---|---|---|
| Klein | 2 Kerne, 2 GB RAM, 1-GbE | 1 000 | bis rund 800 |
| Mittel | 4 Kerne, 4–8 GB RAM, 1-GbE, SSD | 4 000 (Standard) | bis rund 3 500 |
| Groß | 8 Kerne, 16 GB RAM, 10-GbE, SSD/NVMe | 20 000 | bis rund 15 000 |
| Sehr groß | 16 Kerne, 32 GB RAM, 10-GbE oder mehr, NVMe | 50 000 | bis rund 40 000 (Dateilimit prüfen, `ulimit -n`) |

Hinweise:

- Das Verbindungslimit etwas über die erwartete Spitze legen; Verbindungen darüber werden abgewiesen, Clients versuchen es später erneut.
- Bei vielen aktiven Downloads ist meist die Netzwerkanbindung der Engpass: 1 GbE liefert rund 110 MB/s, bei 1000 gleichzeitigen Downloads also nur etwa 110 KB/s je Client.
- „Anfrageprotokoll“ bei vielen Clients auf „alles außer Treffer“ oder weniger stellen.
- Unter Linux den Dienst über die mitgelieferte systemd-Einheit starten (65 536 offene Dateien). Mit eigenem Start `ulimit -n` mindestens auf Verbindungslimit plus 100 setzen.
- Die Zahlen vor dem Produktivbetrieb mit `tests/load.py` auf der eigenen Hardware prüfen; Platte, Anbindung und Ursprung ändern das Ergebnis.

---

Weiter: [Entwicklung](entwicklung.md) · [Übersicht](README.md)
