# Einrichtung, Anmeldung und Clients

Erster Start, Anmeldung am Web-Interface, Notausgänge und die Einrichtung der Windows-Clients.

## Ersteinrichtung (Einrichtungsmodus)

Solange keine Anmeldung eingerichtet ist, ist das Web-Interface **nur auf dem Server selbst** erreichbar
(`http://localhost:8080/`, mit Administratorrechten ohne Anmeldung; Zugriffe über einen anderen Namen oder von anderen Rechnern
werden abgewiesen). Dort unter *Einstellungen › Web-Interface und Anmeldung* Domäne, Domänencontroller und Verbindungsart eintragen,
„Verbindung testen“ und speichern. WinCache prüft die Verbindung vor dem Speichern, damit man sich nicht aussperrt. Danach
verlangt das Web-Interface von jedem die Anmeldung mit dem Domänenkonto.

## Anmeldung und Rollen

Der Browser schickt Benutzername und Kennwort an den Server, der sich damit am Domänencontroller anmeldet (das prüft das Kennwort),
Konto und Gruppen liest und eine Sitzung anlegt. Anmeldung als `name`, `name@firma.example` oder `FIRMA\name`.

| Rolle | Wer | Darf |
|---|---|---|
| Administrator | Standard: *Domänen-Admins* und *Organisations-Admins*; oder die Konten und Gruppen in der Liste „Administratoren“ | alles, auch Einstellungen, Cache leeren, Updates installieren |
| Betrachter | Konten und Gruppen in der Liste „Betrachter“ | Statistiken, Clients, Anfragen, Protokoll und Einstellungen ansehen, nichts ändern |

Wer in keiner Liste steht, bekommt keinen Zugriff. Verbindungsart *signiert* = LDAP auf Port 389 mit StartTLS, *ldaps* = Port 636.
Das Zertifikat des Domänencontrollers kann gegen den Zertifikatsspeicher des Servers geprüft werden (empfohlen, sobald das
Domänen-Zertifikat dort vertraut wird; ab Werk aus, damit die Einrichtung auch mit selbstsignierten Zertifikaten gelingt).

### Notausgänge

Falls man sich ausgesperrt hat (falsche Domäne, Domänencontroller weg, unbrauchbares Zertifikat), gibt es Startparameter, die nur
für den jeweiligen Lauf bzw. einmalig wirken. Sie brauchen Zugriff auf den Server, nicht auf das Web-Interface:

| Parameter | Wirkung |
|---|---|
| `--reset-login` | löscht die Anmeldeeinstellungen und beendet sich; danach gilt wieder der Einrichtungsmodus |
| `--admins 'FIRMA\name'` | das Konto bzw. die Gruppe ist in diesem Lauf zusätzlich Administrator (mehrfach möglich) |
| `--no-https` | HTTPS (Web-Interface und HTTPS-Port des Caches) ist in diesem Lauf abgeschaltet |
| `--admin-listen 127.0.0.1:8080` | Adresse des Web-Interfaces nur für diesen Lauf |

Weitere Parameter: `--data-dir` (Datenverzeichnis), `--database-url postgresql://…` bzw. `WINCACHE_DATABASE_URL` (überschreibt die
gespeicherten Zugangsdaten, z. B. in Containern) und `wincache db-setup` (siehe oben).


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

- Clients laden per **HTTP** vom Cache (optional zusätzlich ein HTTPS-Port). Inhalte, die Microsoft nur per HTTPS ausliefert (z. B. Intune-Win32-Apps), gehen weiterhin direkt zum CDN.
- Keine Verwaltung im Azure-Portal, keine Registrierung beim Delivery-Optimization-Dienst: Clients werden per Richtlinie auf den Server gelenkt.
- Kein Microsoft-Support. Ändern sich Hostnamen oder Anforderungen von Microsoft, muss die Allowlist angepasst werden.
- Objekte werden nicht revalidiert, sondern gelten bis zum eingestellten Höchstalter oder bis zur Verdrängung. Windows-Update-Inhalte sind unveränderlich; veränderliche Hosts gehören in die Bypass-Liste. Die Zugriffszeit für die Verdrängung wird höchstens alle 5 Minuten aktualisiert.
- Am Cache-Port gibt es keine Authentifizierung (wie beim Original); die Host-Allowlist verhindert, dass der Server als offener Proxy missbraucht wird.
- Statistiken und Protokolle stehen in PostgreSQL und bleiben bei einem Neustart erhalten; fällt die Datenbank im Betrieb aus, läuft der Cache weiter und die Statistik wird zwischengepuffert, bis sie wieder da ist (der Puffer ist begrenzt, älterer Rückstand wird verworfen). Beim Start wartet WinCache bis zu 2 Minuten auf die Datenbank.
- **Noch nicht gegen einen echten Windows-Client und kein echtes Active Directory getestet.** Das Anfrageformat (`cacheHostOrigin`) stammt aus der Microsoft-Dokumentation; getestet wurde gegen einen eigenen Test-Ursprungsserver und einen Nachbau des Active Directory (LDAPS und StartTLS).

---

Weiter: [Web-Interface und Einstellungen](einstellungen.md) · [Übersicht](README.md)
