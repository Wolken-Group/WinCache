#!/usr/bin/env python3
"""Integrationstest der Update-Funktion gegen den GitHub-Mock (tests/mock_github.py).

Aufruf: python3 -I tests/test_update.py   (Programm: WINCACHE_BIN, Datenbank: WINCACHE_TEST_PG)
Alle Einstellungen laufen über die Web-API (Einrichtungsmodus, localhost); nur die Test-Umgebung nutzt Umgebungsvariablen.
"""
import hashlib, json, os, urllib.parse, pathlib, subprocess, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as H

ROOT = H.ROOT
GH = "http://127.0.0.1:9100"
CUR = subprocess.run([H.BIN, "--version"], capture_output=True, text=True).stdout.split()[-1]
MAJOR = int(CUR.split(".")[0])
NEW = f"{MAJOR + 1}.0.0"            # vom Mock angebotenes stabiles Release
PRE = f"{MAJOR + 2}.0.0-dev"        # vom Mock angebotene Vorabversion
DEB_NEW = f"wincache_{NEW}_amd64.deb"
DEB_PRE = f"wincache_{PRE.replace('-', '.')}_amd64.deb"
check = H.Checker()
_toggle = [0]


def gh_set(**kw):
    H.request(9100, "GET", "/__set?" + "&".join(f"{k}={int(v) if isinstance(v, bool) else v}" for k, v in kw.items()))


def gh_log():
    return json.loads(H.request(9100, "GET", "/__log")[2])


def make(tmp, name, **kw):
    """Neue Instanz mit eigener Datenbank; die Test-Hooks stehen in der Umgebung."""
    d = tmp / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "helper").write_text("#!/bin/sh\nexit 0\n")
    (d / "helper").chmod(0o755)
    env = {"WINCACHE_UPDATE_API": kw.pop("api", GH), "WINCACHE_UPDATE_FIRST_CHECK_SECS": "3600",
           "WINCACHE_APPLY_HELPER": str(d / "helper"), "WINCACHE_UPDATE_RESULT_DIR": str(d / "result")}
    env.update(kw.pop("env", {}))
    settings = {"update_repo": "Org/public", "update_check_hours": 0}
    settings.update(kw.pop("settings", {}))
    return H.Instance(d, port=18180, settings=settings, env=env, origin="http://127.0.0.1:9", **kw)


def log_has(app, text, audit=False, secs=15):
    """Das Protokoll wird alle 5 s in die Datenbank geschrieben."""
    end = time.time() + secs
    while time.time() < end:
        s, lg = app.get("/logs?level=3" + ("&audit=1" if audit else ""))
        if s == 200 and any(text in r["message"] for r in lg["items"]):
            return True
        time.sleep(0.5)
    return False


def recheck(app):
    """Prüfung erzwingen: Eine geänderte Einstellung verwirft das alte Ergebnis (sonst 10 s Wartezeit)."""
    _toggle[0] += 1
    app.set(update_check_hours=_toggle[0] % 2 * 12)
    return app.post("/update/check")


def main():
    tmp = H.tmpdir("wc-upd-")
    H.spawn([sys.executable, str(ROOT / "tests" / "mock_github.py"), "9100"])
    time.sleep(0.8)
    gh_set(version=NEW, pre_version=PRE)
    try:
        run(tmp)
    finally:
        H.cleanup()
        H.rm(tmp)
    sys.exit(check.finish())


def run(tmp):
    app = make(tmp, "a")
    data = app.data
    upd = data / "updates"

    # --- Grundzustand, Protokoll ------------------------------------------------------------
    check("Protokoll in der Datenbank enthält den Start", log_has(app, f"WinCache {CUR}"))
    s, j = app.get("/update")
    check("vor der ersten Prüfung: kein Update gemeldet", s == 200 and j["update_available"] is False and j["latest"] is None)
    check("aktuelle Version = Build-Version", j["current"] == CUR)
    check("Installation möglich (Helfer vorhanden)", j["can_install"] is True and j["package"] == "deb", str(j))
    check("Repository aus den Einstellungen", j["repo"] == "Org/public")

    # --- Prüfen ----------------------------------------------------------------------------
    s, j = app.post("/update/check")
    check("neuere Version erkannt", s == 200 and j["update_available"] is True and j["latest"]["version"] == NEW, str(j))
    check("passendes Paket gewählt", j["latest"]["asset"] == DEB_NEW and j["latest"]["has_checksums"], str(j["latest"]))
    check("Release-Notizen werden mitgeliefert", "etwas Neues" in j["latest"]["notes"])
    lg = gh_log()
    check("API-Anfrage mit User-Agent und ohne Token", lg[-1]["ua"].startswith("wincache/") and lg[-1]["auth"] is None, str(lg[-1]))
    s, ov = app.get("/overview")
    check("Übersicht meldet das Update", ov["update"]["available"] is True and ov["update"]["latest"] == NEW, str(ov["update"]))
    check("nichts wurde heruntergeladen", not (upd / "pending.deb").exists())

    # --- Prüfsumme falsch ------------------------------------------------------------------
    gh_set(corrupt=True)
    s, j = app.post("/update/install")
    check("verfälschtes Paket wird abgelehnt", s == 400 and "Prüfsumme" in j.get("error", ""), str(j))
    check("verfälschtes Paket bleibt nicht liegen", not (upd / "pending.deb").exists() and not list(upd.glob("*.part")))
    gh_set(corrupt=False)

    # --- Keine SHA256SUMS ------------------------------------------------------------------
    gh_set(nosums=True)
    s, j = app.post("/update/install")
    check("ohne SHA256SUMS wird nicht installiert", s == 400 and "SHA256SUMS" in j.get("error", ""), str(j))
    gh_set(nosums=False)

    # --- Signaturprüfung (optional) --------------------------------------------------------
    def put(**kw):
        return app.post("/settings", {"settings": kw})
    sd = tmp / "sig"
    sd.mkdir(exist_ok=True)
    def ossl_sig(*a, **kw):
        return subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=sd, **kw)
    ossl_sig("genpkey", "-algorithm", "ed25519", "-out", "k1.pem")
    ossl_sig("pkey", "-in", "k1.pem", "-pubout", "-out", "p1.pem")
    ossl_sig("genpkey", "-algorithm", "ed25519", "-out", "k2.pem")
    ossl_sig("pkey", "-in", "k2.pem", "-pubout", "-out", "p2.pem")
    pub1 = (sd / "p1.pem").read_text()
    pub2 = (sd / "p2.pem").read_text()
    def sign_with(key):
        """Signiert die aktuelle SHA256SUMS des Mocks mit dem Release-Skript (Verfahren folgt dem Schlüssel)."""
        dd = sd / "dist"
        dd.mkdir(exist_ok=True)
        (dd / "SHA256SUMS").write_bytes(H.request(9100, "GET", "/download/SHA256SUMS")[2])
        (dd / "SHA256SUMS.sig").unlink(missing_ok=True)
        env = dict(os.environ, UPDATE_SIGNING_KEY=(sd / key).read_text())
        subprocess.run(["bash", str(ROOT / "packaging" / "sign-release.sh"), str(dd)], check=True, capture_output=True, env=env)
        return (dd / "SHA256SUMS.sig").read_text().strip()
    def set_sig(v):
        H.request(9100, "GET", "/__set?sig=" + urllib.parse.quote(v, safe=""))
    s, j = put(update_pubkey_pem="kein schlüssel")
    check("ungültiger Signaturschlüssel wird abgelehnt", s == 400 and "Signaturschlüssel" in str(j), str(j)[:200])
    ossl_sig("genpkey", "-algorithm", "ed25519", "-out", "k3.pem")
    ossl_sig("req", "-x509", "-key", "k3.pem", "-out", "c3.pem", "-subj", "/CN=x", "-days", "2")
    s, j = put(update_pubkey_pem=(sd / "c3.pem").read_text())
    check("Zertifikat statt Schlüssel wird abgelehnt", s == 400, str(j)[:200])
    ossl_sig("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", "rsa1k.pem")
    ossl_sig("pkey", "-in", "rsa1k.pem", "-pubout", "-out", "rsa1kp.pem")
    s, j = put(update_pubkey_pem=(sd / "rsa1kp.pem").read_text())
    check("zu kleiner RSA-Schlüssel wird abgelehnt", s == 400 and "RSA" in str(j), str(j)[:200])
    ossl_sig("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp256k1", "-out", "k1c.pem")
    ossl_sig("pkey", "-in", "k1c.pem", "-pubout", "-out", "k1cp.pem")
    s, j = put(update_pubkey_pem=(sd / "k1cp.pem").read_text())
    check("nicht unterstützte Kurve wird abgelehnt", s == 400 and "Kurve" in str(j), str(j)[:200])
    s, j = put(update_pubkey_pem=pub1)
    check("öffentlicher Ed25519-Schlüssel wird gespeichert", s == 200 and app.get("/update")[1]["signature_required"] is True, str(j)[:200])
    recheck(app)
    check("Release ohne Signatur: Prüfung meldet weiter das Update", app.get("/update")[1]["update_available"] is True)
    s, j = app.post("/update/install")
    check("ohne Signatur wird nicht installiert", s == 400 and "Signatur" in j.get("error", ""), str(j))
    check("ohne Signatur bleibt nichts liegen", not (upd / "pending.deb").exists() and not list(upd.glob("*.part")))
    set_sig(sign_with("k2.pem"))
    s, j = app.post("/update/install")
    check("Signatur eines fremden Schlüssels wird abgelehnt", s == 400 and "Signatur" in j.get("error", ""), str(j))
    set_sig("kein base64!")
    s, j = app.post("/update/install")
    check("unlesbare Signatur wird abgelehnt", s == 400 and "Signatur" in j.get("error", ""), str(j))
    good = sign_with("k1.pem")
    set_sig(good[:-6] + ("AAAAAA" if not good.endswith("AAAAAA") else "BBBBBB"))
    s, j = app.post("/update/install")
    check("verfälschte Signatur wird abgelehnt", s == 400 and "Signatur" in j.get("error", ""), str(j))
    check("nach Ablehnung liegt kein Paket bereit", not (upd / "pending.deb").exists())
    s, j = put(update_pubkey_pem=pub2)
    set_sig(good)
    s, j = app.post("/update/install")
    check("gültige Signatur, aber anderer hinterlegter Schlüssel: abgelehnt", s == 400 and "Signatur" in j.get("error", ""), str(j))
    s, j = put(update_pubkey_pem=pub1)
    s, j = app.post("/update/install")
    check("gültige Signatur: Installation wird übergeben", s == 200 and j.get("ok") is True, str(j))
    check("mit gültiger Signatur liegt das Paket bereit", (upd / "pending.deb").is_file())
    (upd / "pending.deb").unlink()
    (upd / "last.json").unlink(missing_ok=True)
    # Verfahren folgt dem Schlüssel: RSA, ECDSA P-256 und P-384 (Signatur jeweils mit dem Release-Skript)
    for name, gen in (("rsa", ["RSA", "-pkeyopt", "rsa_keygen_bits:2048"]), ("p256", ["EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
                      ("p384", ["EC", "-pkeyopt", "ec_paramgen_curve:P-384"])):
        ossl_sig("genpkey", "-algorithm", *gen, "-out", f"{name}.pem")
        ossl_sig("pkey", "-in", f"{name}.pem", "-pubout", "-out", f"{name}p.pem")
        put(update_pubkey_pem=(sd / f"{name}p.pem").read_text())
        set_sig(sign_with(f"{name}.pem"))
        s, j = app.post("/update/install")
        check(f"{name}: gültige Signatur wird akzeptiert", s == 200 and j.get("ok") is True, str(j))
        (upd / "pending.deb").unlink(missing_ok=True)
        (upd / "last.json").unlink(missing_ok=True)
        set_sig(sign_with("k2.pem"))
        s, j = app.post("/update/install")
        check(f"{name}: Signatur eines anderen Schlüssels wird abgelehnt", s == 400 and "Signatur" in j.get("error", ""), str(j))
        check(f"{name}: nach Ablehnung liegt kein Paket bereit", not (upd / "pending.deb").exists())
    s, j = put(update_pubkey_pem="")
    check("Schlüssel lässt sich wieder entfernen", s == 200 and app.get("/update")[1]["signature_required"] is False, str(j)[:200])
    set_sig("")

    # --- Erfolgreiche Übergabe -------------------------------------------------------------
    gh_set(redirect=False)
    before = len(gh_log())
    s, j = app.post("/update/install")
    check("Installation wird übergeben", s == 200 and j.get("ok") is True, str(j))
    pend = upd / "pending.deb"
    expect = hashlib.sha256((f"inhalt von {DEB_NEW}\n".encode()) * 2000).hexdigest()
    check("pending.deb liegt bereit und passt zur Prüfsumme", pend.is_file() and hashlib.sha256(pend.read_bytes()).hexdigest() == expect)
    check("Marker für das Ergebnis geschrieben", json.loads((upd / "last.json").read_text())["target"] == NEW)
    paths = [e["path"] for e in gh_log()[before:]]
    check("ohne Token: öffentliche Download-URL, kein API-Asset-Aufruf",
          any(p.startswith("/download/" + DEB_NEW) for p in paths) and not any("/releases/assets/" in p for p in paths), str(paths))
    check("Status nach Übergabe: installing", app.get("/update")[1]["status"] == "installing")
    check("Installation steht im Audit-Protokoll", log_has(app, "Update", audit=True))
    pend.unlink()                       # Der Helfer (root) würde jetzt installieren und neu starten – hier: nur Neustart
    app.restart()
    lr = app.get("/update")[1]["last_result"]
    check("nach Neustart: nicht übernommenes Update wird gemeldet (Version blieb unverändert)",
          lr is not None and lr["ok"] is False and "nicht übernommen" in lr["message"], str(lr))
    check("Marker nach Auswertung entfernt", not (upd / "last.json").exists())

    # --- Schon aktuell ---------------------------------------------------------------------
    gh_set(version=CUR)
    s, j = recheck(app)
    check("gleiche Version: kein Update", j["update_available"] is False and j["latest"]["version"] == CUR, str(j))
    s, j = app.post("/update/install")
    check("Installieren bei aktueller Version wird abgelehnt", s == 400 and "neuesten Stand" in j.get("error", ""), str(j))
    gh_set(version=NEW)

    # --- Einstellungen: Repo/Token ändern ------------------------------------------------------
    def put(**kw):
        return app.post("/settings", {"settings": kw})
    s, j = put(update_repo="kaputt")
    check("ungültiges Repository wird abgelehnt", s == 400, str(j))
    s, j = put(update_repo="https://evil.example/a/b")
    check("fremde URL als Repository wird abgelehnt", s == 400, str(j))
    s, j = put(update_token="hat leer zeichen")
    check("Token mit Leerzeichen wird abgelehnt", s == 400, str(j))
    s, j = put(update_repo="https://github.com/Org/private.git", update_prereleases=False)
    check("Repository per URL änderbar", s == 200 and j["settings"]["update_repo"] == "Org/private", str(j)[:200])
    s, j = app.post("/update/check")
    check("privates Repo ohne Token: verständliche Fehlermeldung", s in (400, 502) and "Token" in j.get("error", ""), str(j))
    put(update_token="falsches")
    s, j = app.post("/update/check")
    check("falscher GitHub-Token: 401 wird erklärt", s in (400, 502) and "401" in j.get("error", ""), str(j))
    s, j = put(update_token="tok123")
    check("Token gesetzt, aber nie ausgeliefert", s == 200 and j["secrets"]["update_token_set"] is True and "tok123" not in json.dumps(j))
    check("Token auch nicht in der Datenbank im Klartext", "tok123" not in app.sql("SELECT coalesce(string_agg(encode(data,'escape'),','),'') FROM secrets"))
    check("Token weder in Einstellungen noch in der Übersicht", "tok123" not in json.dumps(app.get("/settings")[1]) + json.dumps(app.get("/overview")[1]))
    s, j = app.post("/update/check")
    check("privates Repo mit Token: Release gefunden", s == 200 and j["update_available"] and j["latest"]["version"] == NEW, str(j))
    before = len(gh_log())
    gh_set(redirect=True)
    s, j = app.post("/update/install")
    check("privates Repo: Installation über API-URL mit Weiterleitung", s == 200, str(j))
    new = [e for e in gh_log()[before:] if "/releases/assets/" in e["path"]]
    check("API-Asset-Aufrufe mit Token und octet-stream", new and all(e["auth"] == "Bearer tok123" and "octet-stream" in e["accept"] for e in new), str(new))
    check("pending.deb bei privatem Repo vorhanden", (upd / "pending.deb").is_file())
    (upd / "pending.deb").unlink()
    gh_set(redirect=False)

    # --- Token nur an den API-Host ------------------------------------------------------------
    gh_set(foreign=True)
    recheck(app)
    before = len(gh_log())
    s, j = app.post("/update/install")
    check("Asset-URL auf fremdem Host: Token wird nicht gesendet, Installation abgelehnt", s == 400 and "API-Host" in j.get("error", ""), str(j))
    check("kein Aufruf an den fremden Host mit Token", not any(e["auth"] for e in gh_log()[before:] if "/releases/assets/" in e["path"]))
    gh_set(foreign=False)

    # --- Vorabversionen -------------------------------------------------------------------------
    put(update_token="", update_repo="Org/public")
    check("Token entfernbar", app.get("/update")[1]["token_set"] is False)
    j = recheck(app)[1]
    check("ohne Vorabversionen: nur das stabile Release", j["latest"]["version"] == NEW and not j["latest"]["prerelease"], str(j.get("latest")))
    put(update_prereleases=True)
    j = app.post("/update/check")[1]
    check("mit Vorabversionen: neueste Vorabversion", j["latest"]["version"] == PRE and j["latest"]["prerelease"], str(j.get("latest")))
    check("Vorabversion hat passendes Paket (Punkte statt Bindestrich im deb-Namen)", j["latest"]["asset"] == DEB_PRE, str(j.get("latest")))
    put(update_prereleases=False)

    # --- Persistenz in der Datenbank --------------------------------------------------------------
    put(update_repo="Org/private", update_token="tok123", update_auto=True)
    app.restart()
    j = app.get("/update")[1]
    check("Einstellungen überleben den Neustart", j["repo"] == "Org/private" and j["token_set"] and j["auto"] is True, str(j))
    put(update_auto=False, update_repo="Org/public", update_token="")

    # --- Sperre: nur benachrichtigen --------------------------------------------------------------
    put(update_notify_only=True)
    j = app.get("/update")[1]
    check("notify-only wird angezeigt, Installation nicht möglich", j["notify_only"] and not j["can_install"], str(j))
    s, j = app.post("/update/install")
    check("notify-only: Installation verweigert", s in (400, 403) and "Nur benachrichtigen" in j.get("error", ""), f"{s} {j}")
    put(update_notify_only=False)

    # --- Zusätzliche Zertifizierungsstelle ----------------------------------------------------------
    s, j = put(update_ca_pem="kein zertifikat")
    check("ungültiges PEM wird abgelehnt", s == 400, str(j)[:200])
    s, j = put(update_ca_pem="-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    check("kaputtes Zertifikat wird abgelehnt", s == 400, str(j)[:200])
    app.stop()

    # --- Fehlerursache -------------------------------------------------------------------------------
    app = make(tmp, "b", api="http://127.0.0.1:9")                          # nichts hört auf Port 9
    s, j = app.post("/update/check")
    err = j.get("error", "")
    check("Fehler nennt die Ursache, nicht nur 'GitHub nicht erreichbar'", s in (400, 502) and "GitHub nicht erreichbar" in err and ("onnect" in err or "refused" in err.lower()), err)
    check("Fehler enthält den Proxy-Hinweis", "Proxy" in err, err)
    check("Fehler steht auch in der Statusanzeige", "Proxy" in (app.get("/update")[1]["last_error"] or ""))
    app.stop()

    # --- Zertifikatsfehler: gesendete Kette wird angezeigt ---------------------------------------------
    certdir = tmp / "tls"
    certdir.mkdir(exist_ok=True)
    def ossl(*a):
        subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=certdir)
    # Zertifizierungsstelle „Mock Firewall CA“ und ein davon ausgestelltes Serverzertifikat für 127.0.0.1
    ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=Mock Firewall CA")
    ossl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "leaf.csr", "-subj", "/CN=mock-server")
    (certdir / "ext.cnf").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
    ossl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "c.pem", "-days", "2", "-extfile", "ext.cnf")
    tls_srv = H.spawn([sys.executable, "-c", (
        "import http.server, ssl, sys\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        self.send_response(200); self.end_headers(); self.wfile.write(b'{}')\n"
        "    def log_message(self, *a): pass\n"
        "c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[1], sys.argv[2])\n"
        "s = http.server.HTTPServer(('127.0.0.1', 9443), H); s.socket = c.wrap_socket(s.socket, server_side=True)\n"
        "s.serve_forever()\n"), str(certdir / "c.pem"), str(certdir / "k.pem")], stderr=subprocess.DEVNULL)
    time.sleep(0.8)
    app = make(tmp, "c", api="https://127.0.0.1:9443")
    s, j = app.post("/update/check")
    err = j.get("error", "")
    check("Zertifikatsfehler wird gemeldet", s in (400, 502) and ("UnknownIssuer" in err or "ertificate" in err), err)
    check("Fehler zeigt das vom Server gesendete Zertifikat", "Mock Firewall CA" in err and "127.0.0.1:9443" in err, err)
    check("Fehler nennt die möglichen Ursachen", "Stammzertifikat" in err and "Proxy" in err, err)
    check("Zertifikatsfehler steht auch in der Statusanzeige", "Mock Firewall CA" in (app.get("/update")[1]["last_error"] or ""))
    # … und mit der zusätzlichen Zertifizierungsstelle (PEM) im Web-Interface funktioniert es
    pem = (certdir / "ca.pem").read_text()
    s, j = app.post("/settings", {"settings": {"update_ca_pem": pem}})
    check("zusätzliche Zertifizierungsstelle (PEM) wird gespeichert", s == 200 and app.get("/update")[1]["ca_count"] == 1, f"{s} {str(j)[:200]}")
    s, j = app.post("/update/check")
    check("mit der zusätzlichen Zertifizierungsstelle wird die TLS-Verbindung akzeptiert (Antwort ist kein Release, aber kein Zertifikatsfehler)",
          "UnknownIssuer" not in j.get("error", "") and "Zertifikatskette" not in j.get("error", ""), str(j)[:300])
    app.stop()
    tls_srv.terminate()

    # --- Proxy ----------------------------------------------------------------------------------------------
    proxy = H.spawn([sys.executable, str(ROOT / "tests" / "mock_proxy.py"), "9200", "", "github.invalid=127.0.0.1"])
    H.spawn([sys.executable, str(ROOT / "tests" / "mock_proxy.py"), "9201", "bob:geheim", "github.invalid=127.0.0.1"])
    time.sleep(0.8)
    api = "http://github.invalid:9100"
    app = make(tmp, "d", api=api)
    s, j = app.post("/update/check")
    check("ohne Proxy ist der API-Name nicht erreichbar", s in (400, 502), str(j.get("error")))
    for bad in ["ftp://x:1", "http://", "http://a b:1", "x" * 400]:
        check(f"ungültiger Proxy abgelehnt ({bad[:14]})", app.post("/settings", {"settings": {"update_proxy": bad}})[0] == 400)
    s, j = app.post("/settings", {"settings": {"update_proxy": "127.0.0.1:9200"}})
    check("Proxy ohne Schema wird als http:// übernommen", s == 200 and j["secrets"]["update_proxy"] == "http://127.0.0.1:9200" and not j["secrets"]["update_proxy_has_credentials"], str(j.get("secrets")))
    s, j = app.post("/update/check")
    check("Prüfung läuft über den Proxy", s == 200 and j["update_available"] is True, str(j.get("error")))
    plog = json.loads(H.request(9200, "GET", "/__log")[2])
    check("Proxy hat die API-Anfrage gesehen", any("github.invalid:9100/repos/Org/public/releases/latest" in u for u in plog), str(plog))
    app.restart()
    check("Proxy bleibt nach dem Neustart gespeichert", app.get("/update")[1]["proxy"] == "http://127.0.0.1:9200")
    s, j = app.post("/settings", {"settings": {"update_proxy": "http://bob:geheim@127.0.0.1:9201"}})
    sec = j["secrets"]
    check("Proxy-Zugangsdaten werden in der Anzeige verborgen", s == 200 and "geheim" not in json.dumps(j) and sec["update_proxy_has_credentials"] and sec["update_proxy"] == "http://***@127.0.0.1:9201", str(sec))
    check("Proxy-Zugangsdaten weder in /api/update noch in der Übersicht", "geheim" not in json.dumps(app.get("/update")[1]) + json.dumps(app.get("/overview")[1]))
    s, j = app.post("/update/check")
    check("Proxy mit Anmeldung funktioniert", s == 200 and j["update_available"] is True, str(j.get("error")))
    app.post("/settings", {"settings": {"update_proxy": "http://bob:falsch@127.0.0.1:9201"}})
    s, j = app.post("/update/check")
    check("falsche Proxy-Zugangsdaten werden gemeldet", s in (400, 502) and "407" in j.get("error", ""), str(j.get("error")))
    time.sleep(6)
    s, lg = app.get("/logs?level=3")
    check("Zugangsdaten stehen nicht im Protokoll", s == 200 and lg["items"] and "geheim" not in json.dumps(lg) and "falsch@" not in json.dumps(lg))
    check("Zugangsdaten stehen nicht im Klartext in der Datenbank", "geheim" not in app.sql("SELECT coalesce(string_agg(encode(data,'escape'),','),'') FROM secrets"))
    s, j = app.post("/settings", {"settings": {"update_proxy": ""}})
    check("Proxy zurücksetzen", s == 200 and j["secrets"]["update_proxy"] == "", str(j.get("secrets")))
    app.stop()
    # Umgebungs-Proxy (HTTP_PROXY) gilt standardmäßig; 'direct' ignoriert ihn
    app = make(tmp, "e", api=api, env={"HTTP_PROXY": "http://127.0.0.1:9200", "http_proxy": "http://127.0.0.1:9200"})
    s, j = app.post("/update/check")
    check("Umgebungs-Proxy wird standardmäßig verwendet", s == 200 and j["update_available"] is True, str(j.get("error")))
    app.post("/settings", {"settings": {"update_proxy": "direct"}})
    check("'direct' ignoriert den Umgebungs-Proxy", app.post("/update/check")[0] in (400, 502))
    app.stop()
    proxy.terminate()

    # --- Automatische Installation -----------------------------------------------------------------------------
    app = make(tmp, "f", settings={"update_auto": True, "update_check_hours": 1}, env={"WINCACHE_UPDATE_FIRST_CHECK_SECS": "1"})
    upd = app.data / "updates"
    end = time.time() + 20
    while time.time() < end and not (upd / "pending.deb").exists():
        time.sleep(0.3)
    check("Auto-Update lädt und übergibt das Paket", (upd / "pending.deb").exists())
    app.stop()

    # --- Ohne Helfer keine Installation -------------------------------------------------------------------------------
    app = make(tmp, "g")
    (tmp / "g" / "helper").unlink()
    app.restart()
    j = app.get("/update")[1]
    check("ohne Update-Helfer: nur Hinweis, keine Installation", j["can_install"] is False)
    app.post("/update/check")
    s, j = app.post("/update/install")
    check("Installation ohne Helfer wird abgelehnt", s == 400 and "nur mit" in j.get("error", ""), str(j))
    check("dabei wird nichts geladen", not (app.data / "updates" / "pending.deb").exists())
    app.stop()


main()
