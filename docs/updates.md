# Updates, Integrität und Signaturen

Update über GitHub-Releases, Prüfung der Pakete und Cache-Objekte.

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
sie beim Laden geprüft; bei Abweichung wird nichts abgelegt. Slices ohne gespeicherte Summe erhalten sie beim ersten Lesen.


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
wird das Update abgelehnt (Meldung im Web-Interface). Ist kein Schlüssel hinterlegt, verhält sich der Updater wie bisher. Releases ohne
Signatur lassen sich dann nicht einspielen – den Schlüssel erst eintragen, wenn ein signiertes Release
vorliegt. Die GitHub Actions im Build sind auf Commit-SHAs festgelegt (Dependabot aktualisiert sie).

---

Weiter: [Sicherheit](sicherheit.md) · [Übersicht](README.md)
