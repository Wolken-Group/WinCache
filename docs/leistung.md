# Leistung

Auslegung und Messwerte.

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

---

Weiter: [Entwicklung](entwicklung.md) · [Übersicht](README.md)
