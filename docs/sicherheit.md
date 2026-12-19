# Sicherheit

Sicherheitsmerkmale und Hinweise zum Betrieb.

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

---

Weiter: [Leistung](leistung.md) · [Übersicht](README.md)
