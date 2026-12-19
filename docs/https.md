# HTTPS und Zertifikate

Zertifikatsquellen für das Web-Interface und den HTTPS-Port des Caches.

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
Schlüssel gehört nicht zum Zertifikat, Zertifikat nicht gefunden). Ein im Web-Interface hinterlegtes Zertifikat wird beim Wechsel zu einer anderen Quelle nicht gelöscht. Hochladen und Erzeugen ist nur bei der Quelle *Web-Interface* möglich.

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

---

Weiter: [Updates](updates.md) · [Übersicht](README.md)
