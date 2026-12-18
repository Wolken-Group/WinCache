#!/usr/bin/env python3
"""Integrationstest der Update-Funktion gegen den GitHub-Mock (tests/mock_github.py).

Aufruf: python3 -I tests/test_update.py [Pfad/zu/wincache]
Startet und beendet nur die eigenen Prozesse.
"""
import hashlib, json, os, pathlib, shutil, signal, stat, subprocess, sys, tempfile, time, urllib.request, urllib.error

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = str(pathlib.Path(sys.argv[1]).resolve()) if len(sys.argv) > 1 else str(ROOT / "target" / "release" / "wincache")
GH = "http://127.0.0.1:9100"
# Version des getesteten Programms (im CI aus WINCACHE_VERSION, lokal aus Cargo.toml)
CUR = subprocess.run([BIN, "--version"], capture_output=True, text=True).stdout.split()[-1]
MAJOR = int(CUR.split(".")[0])
NEW = f"{MAJOR + 1}.0.0"            # vom Mock angebotenes stabiles Release
PRE = f"{MAJOR + 2}.0.0-dev"        # vom Mock angebotene Vorabversion
DEB_NEW = f"wincache_{NEW}_amd64.deb"
DEB_PRE = f"wincache_{PRE.replace('-', '.')}_amd64.deb"
fails = []
procs = []


def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if (extra and not cond) else ""))
    if not cond:
        fails.append(name)


def http(method, url, headers=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    h = dict(headers or {})
    if data is not None:
        h["content-type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else raw)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def gh_set(**kw):
    http("GET", GH + "/__set?" + "&".join(f"{k}={int(v) if isinstance(v, bool) else v}" for k, v in kw.items()))


def gh_log():
    return http("GET", GH + "/__log")[1]


def wait_port(port, secs=10):
    end = time.time() + secs
    while time.time() < end:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1).read()
            return True
        except Exception:
            time.sleep(0.1)
    return False


class App:
    def __init__(self, tmp, extra=(), port=18180, env=None, token="secret"):
        self.tmp, self.port = pathlib.Path(tmp), port
        self.admin = f"http://127.0.0.1:{port + 1}"
        self.token = token
        args = [BIN, "--listen", f"127.0.0.1:{port}", "--admin-listen", f"127.0.0.1:{port + 1}",
                "--data-dir", str(self.tmp / "data"),
                "--log-file", str(self.tmp / "app.log")]
        if "--update-api" not in extra:
            args += ["--update-api", GH]
        if "--update-check-hours" not in extra:
            args += ["--update-check-hours", "0"]
        if token:
            args += ["--admin-token", token]
        args += list(extra)
        e = dict(os.environ, WINCACHE_APPLY_HELPER=str(self.tmp / "helper"))
        e.update(env or {})
        self.p = subprocess.Popen(args, cwd=self.tmp, env=e, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(self.p)
        if not wait_port(port + 1):
            raise SystemExit("App startet nicht: " + (self.tmp / "app.log").read_text())

    def stop(self):
        self.p.send_signal(signal.SIGTERM)
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()

    def get(self, path):
        return http("GET", self.admin + path)

    def post(self, path, body=None, token="__default__"):
        t = self.token if token == "__default__" else token
        return http("POST", self.admin + path, {"x-admin-token": t} if t else {}, body)


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="wc-upd-"))
    (tmp / "helper").write_text("#!/bin/sh\nexit 0\n")
    mock = subprocess.Popen([sys.executable, str(ROOT / "tests" / "mock_github.py"), "9100"])
    procs.append(mock)
    time.sleep(0.8)
    gh_set(version=NEW, pre_version=PRE)
    try:
        run(tmp)
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{len(fails)} FEHLER" if fails else "\nalle Prüfungen bestanden")
    sys.exit(1 if fails else 0)


def run(tmp):
    data = tmp / "data"
    upd = data / "updates"

    # --- Konfigurationsdatei, Token-Datei, Logdatei ----------------------------------
    (tmp / "wincache.toml").write_text('update-repo = "Org/public"\nmax-size-mb = 123\n')
    app = App(tmp, token=None)  # kein --admin-token: wird erzeugt
    tok_file = data / "admin-token"
    check("Token-Datei wird beim ersten Start erzeugt", tok_file.is_file())
    check("Token-Datei nur für den Besitzer lesbar", stat.S_IMODE(tok_file.stat().st_mode) == 0o600)
    app.token = tok_file.read_text().strip()
    log = (tmp / "app.log").read_text()
    check("Logdatei enthält den Start", f"WinCache {CUR} startet" in log, log[:200])
    check("Token steht nicht im Log", app.token not in log)
    check("Konfigdatei aus ./wincache.toml gelesen (Repository)", app.get("/api/update")[1]["repo"] == "Org/public")
    check("Konfigdatei: max-size-mb übernommen", app.get("/api/config")[1]["max_bytes"] == 123 * 1024 * 1024)
    check("Cache-Verzeichnis liegt standardmäßig im Datenverzeichnis", app.get("/api/config")[1]["cache_dir"] == str(data / "cache"))
    check("automatisch erzeugtes Token erlaubt Schreibzugriff", app.post("/api/sweep")[0] == 200)
    check("falsches Token wird abgelehnt", app.post("/api/sweep", token="falsch")[0] == 401)

    # --- Prüfen ----------------------------------------------------------------------
    s, j = app.get("/api/update")
    check("vor der ersten Prüfung: kein Update gemeldet", s == 200 and j["update_available"] is False and j["latest"] is None)
    check("aktuelle Version = Build-Version", j["current"] == CUR)
    check("Installation möglich (Helfer vorhanden)", j["can_install"] is True and j["package"] == "deb", str(j))
    s, j = app.post("/api/update/check", token=None)
    check("Prüfen braucht kein Token", s == 200)
    check("neuere Version erkannt", j["update_available"] is True and j["latest"]["version"] == NEW, str(j))
    check("passendes Paket gewählt", j["latest"]["asset"] == DEB_NEW and j["latest"]["has_checksums"], str(j["latest"]))
    check("Release-Notizen werden mitgeliefert", "etwas Neues" in j["latest"]["notes"])
    log = gh_log()
    check("API-Anfrage mit User-Agent und ohne Token", log[-1]["ua"].startswith("wincache/") and log[-1]["auth"] is None, str(log[-1]))

    # --- Installation: Berechtigung --------------------------------------------------
    check("Installieren ohne Token → 401", app.post("/api/update/install", token=None)[0] == 401)
    check("Installieren mit falschem Token → 401", app.post("/api/update/install", token="x")[0] == 401)
    check("Einstellungen ohne Token → 401", app.post("/api/update/settings", {"repo": "A/b"}, token=None)[0] == 401)
    check("nichts wurde heruntergeladen", not (upd / "pending.deb").exists())

    # --- Prüfsumme falsch ------------------------------------------------------------
    gh_set(corrupt=True)
    s, j = app.post("/api/update/install")
    check("verfälschtes Paket wird abgelehnt", s == 400 and "Prüfsumme" in j.get("error", ""), str(j))
    check("verfälschtes Paket bleibt nicht liegen", not (upd / "pending.deb").exists() and not list(upd.glob("*.part")))
    gh_set(corrupt=False)

    # --- Keine SHA256SUMS ------------------------------------------------------------
    gh_set(nosums=True)
    s, j = app.post("/api/update/install")
    check("ohne SHA256SUMS wird nicht installiert", s == 400 and "SHA256SUMS" in j.get("error", ""), str(j))
    gh_set(nosums=False)

    # --- Erfolgreiche Übergabe -------------------------------------------------------
    gh_set(redirect=False)
    gh_http = gh_log()
    s, j = app.post("/api/update/install")
    check("Installation wird übergeben", s == 200 and j.get("ok") is True, str(j))
    pend = upd / "pending.deb"
    expect = hashlib.sha256((f"inhalt von {DEB_NEW}\n".encode()) * 2000).hexdigest()
    check("pending.deb liegt bereit und passt zur Prüfsumme", pend.is_file() and hashlib.sha256(pend.read_bytes()).hexdigest() == expect)
    check("Marker für das Ergebnis geschrieben", json.loads((upd / "last.json").read_text())["target"] == NEW)
    paths = [e["path"] for e in gh_log()[len(gh_http):]]
    check("ohne Token: öffentliche Download-URL, kein API-Asset-Aufruf",
          any(p.startswith("/download/" + DEB_NEW) for p in paths) and not any("/releases/assets/" in p for p in paths), str(paths))
    check("Status nach Übergabe: installing", app.get("/api/update")[1]["status"] == "installing")
    # Der Helfer (root) würde jetzt installieren und neu starten – hier: Neustart der App
    pend.unlink()
    app.stop()
    app = App(tmp)
    s, j = app.get("/api/update")
    lr = j["last_result"]
    check("nach Neustart: nicht übernommenes Update wird gemeldet (Version blieb unverändert)",
          lr is not None and lr["ok"] is False and "nicht übernommen" in lr["message"], str(lr))
    check("Marker nach Auswertung entfernt", not (upd / "last.json").exists())

    # --- Schon aktuell ---------------------------------------------------------------
    gh_set(version=CUR)
    app.post("/api/update/check", token=None)
    time.sleep(10.2)
    s, j = app.post("/api/update/check", token=None)
    check("gleiche Version: kein Update", j["update_available"] is False and j["latest"]["version"] == CUR, str(j))
    s, j = app.post("/api/update/install")
    check("Installieren bei aktueller Version wird abgelehnt", s == 400 and "neuesten Stand" in j.get("error", ""), str(j))
    gh_set(version=NEW)

    # --- Einstellungen: Repo/Token ändern ---------------------------------------------
    s, j = app.post("/api/update/settings", {"repo": "kaputt"})
    check("ungültiges Repository wird abgelehnt", s == 400, str(j))
    s, j = app.post("/api/update/settings", {"repo": "https://evil.example/a/b"})
    check("fremde URL als Repository wird abgelehnt", s == 400, str(j))
    s, j = app.post("/api/update/settings", {"token": "hat leer zeichen"})
    check("Token mit Leerzeichen wird abgelehnt", s == 400, str(j))
    s, j = app.post("/api/update/settings", {"repo": "https://github.com/Org/private.git", "prereleases": False})
    check("Repository per URL änderbar", s == 200 and j["repo"] == "Org/private", str(j))
    time.sleep(0.2)
    s, j = app.post("/api/update/check", token=None)
    check("privates Repo ohne Token: verständliche Fehlermeldung", s == 502 and "Token" in j.get("error", ""), str(j))
    s, j = app.post("/api/update/settings", {"token": "falsches"})
    s, j = app.post("/api/update/check", token=None)
    check("falscher GitHub-Token: 401 wird erklärt", s == 502 and "401" in j.get("error", ""), str(j))
    s, j = app.post("/api/update/settings", {"token": "tok123"})
    check("Token gesetzt, aber nie ausgeliefert", s == 200 and j["token_set"] is True and "tok123" not in json.dumps(j))
    check("Token auch nicht in /api/config", "tok123" not in json.dumps(app.get("/api/config")[1]))
    sf = data / "settings.json"
    check("settings.json nur für den Besitzer lesbar", stat.S_IMODE(sf.stat().st_mode) == 0o600)
    time.sleep(10.2)
    s, j = app.post("/api/update/check", token=None)
    check("privates Repo mit Token: Release gefunden", s == 200 and j["update_available"] and j["latest"]["version"] == NEW, str(j))
    gh_http = gh_log()
    gh_set(redirect=True)
    s, j = app.post("/api/update/install")
    check("privates Repo: Installation über API-URL mit Weiterleitung", s == 200, str(j))
    new = [e for e in gh_log()[len(gh_http):] if "/releases/assets/" in e["path"]]
    check("API-Asset-Aufrufe mit Token und octet-stream", new and all(e["auth"] == "Bearer tok123" and "octet-stream" in e["accept"] for e in new), str(new))
    check("pending.deb bei privatem Repo vorhanden", (upd / "pending.deb").is_file())
    (upd / "pending.deb").unlink()
    gh_set(redirect=False)

    # --- Token nur an den API-Host -----------------------------------------------------
    gh_set(foreign=True)
    time.sleep(10.2)
    app.post("/api/update/check", token=None)
    gh_http = gh_log()
    s, j = app.post("/api/update/install")
    check("Asset-URL auf fremdem Host: Token wird nicht gesendet, Installation abgelehnt",
          s == 400 and "API-Host" in j.get("error", ""), str(j))
    check("kein Aufruf an den fremden Host mit Token", not any(e["auth"] for e in gh_log()[len(gh_http):] if "/releases/assets/" in e["path"]))
    gh_set(foreign=False)

    # --- Vorabversionen ----------------------------------------------------------------
    app.post("/api/update/settings", {"token": "", "repo": "Org/public"})
    check("Token entfernbar", app.get("/api/update")[1]["token_set"] is False)
    time.sleep(10.2)
    j = app.post("/api/update/check", token=None)[1]
    check("ohne Vorabversionen: nur das stabile Release", j["latest"]["version"] == NEW and not j["latest"]["prerelease"], str(j.get("latest")))
    app.post("/api/update/settings", {"prereleases": True})
    time.sleep(10.2)
    j = app.post("/api/update/check", token=None)[1]
    check("mit Vorabversionen: neueste Vorabversion", j["latest"]["version"] == PRE and j["latest"]["prerelease"], str(j.get("latest")))
    check("Vorabversion hat passendes Paket (Punkte statt Bindestrich im deb-Namen)", j["latest"]["asset"] == DEB_PRE, str(j.get("latest")))
    app.post("/api/update/settings", {"prereleases": False})

    # --- Persistenz --------------------------------------------------------------------
    app.post("/api/update/settings", {"repo": "Org/private", "token": "tok123", "auto": True})
    app.stop()
    app = App(tmp)
    j = app.get("/api/update")[1]
    check("Einstellungen überleben den Neustart", j["repo"] == "Org/private" and j["token_set"] and j["auto"] is True, str(j))
    app.post("/api/update/settings", {"auto": False, "repo": "Org/public", "token": ""})
    app.stop()

    # --- Fehlerursache und Proxy ------------------------------------------------------------
    app = App(tmp, extra=["--update-api", "http://127.0.0.1:9"])  # nichts hört auf Port 9
    s, j = app.post("/api/update/check", token=None)
    check("Fehler nennt die Ursache, nicht nur 'GitHub nicht erreichbar'", s == 502 and "GitHub nicht erreichbar" in j.get("error", "") and ("onnect" in j["error"] or "refused" in j["error"].lower()), str(j.get("error")))
    check("Fehler enthält den Proxy-Hinweis", "Proxy" in j.get("error", ""), str(j.get("error")))
    check("Fehler steht auch in der Statusanzeige", "Proxy" in (app.get("/api/update")[1]["last_error"] or ""))
    app.stop()

    # --- Zertifikatsfehler: gesendete Kette wird angezeigt --------------------------------
    certdir = tmp / "tls"
    certdir.mkdir(exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(certdir / "k.pem"),
                    "-out", str(certdir / "c.pem"), "-days", "2", "-subj", "/CN=Mock Firewall CA",
                    "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
    tls_srv = subprocess.Popen([sys.executable, "-c", (
        "import http.server, ssl, sys\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        self.send_response(200); self.end_headers(); self.wfile.write(b'{}')\n"
        "    def log_message(self, *a): pass\n"
        "c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[1], sys.argv[2])\n"
        "s = http.server.HTTPServer(('127.0.0.1', 9443), H); s.socket = c.wrap_socket(s.socket, server_side=True)\n"
        "s.serve_forever()\n"), str(certdir / "c.pem"), str(certdir / "k.pem")], stderr=subprocess.DEVNULL)
    procs.append(tls_srv)
    time.sleep(0.8)
    app = App(tmp, extra=["--update-api", "https://127.0.0.1:9443"])
    s, j = app.post("/api/update/check", token=None)
    err = j.get("error", "")
    check("Zertifikatsfehler wird gemeldet", s == 502 and ("UnknownIssuer" in err or "ertificate" in err), err)
    check("Fehler zeigt das vom Server gesendete Zertifikat", "Mock Firewall CA" in err and "127.0.0.1:9443" in err, err)
    check("Fehler nennt die möglichen Ursachen", "Stammzertifikat" in err and "Proxy" in err, err)
    check("Zertifikatsfehler steht auch in der Statusanzeige", "Mock Firewall CA" in (app.get("/api/update")[1]["last_error"] or ""))
    app.stop()
    tls_srv.terminate()

    proxy = subprocess.Popen([sys.executable, str(ROOT / "tests" / "mock_proxy.py"), "9200", "", "github.invalid=127.0.0.1"])
    proxy_auth = subprocess.Popen([sys.executable, str(ROOT / "tests" / "mock_proxy.py"), "9201", "bob:geheim", "github.invalid=127.0.0.1"])
    procs.extend([proxy, proxy_auth])
    time.sleep(0.8)
    shutil.rmtree(data, ignore_errors=True)
    api = "http://github.invalid:9100"
    app = App(tmp, extra=["--update-api", api, "--update-repo", "Org/public"])
    s, j = app.post("/api/update/check", token=None)
    check("ohne Proxy ist der API-Name nicht erreichbar", s == 502, str(j.get("error")))
    for bad in ["ftp://x:1", "http://", "http://a b:1", "x" * 400]:
        check(f"ungültiger Proxy abgelehnt ({bad[:14]})", app.post("/api/update/settings", {"proxy": bad})[0] == 400)
    s, j = app.post("/api/update/settings", {"proxy": "127.0.0.1:9200"})
    check("Proxy ohne Schema wird als http:// übernommen", s == 200 and j["proxy"] == "http://127.0.0.1:9200" and not j["proxy_has_credentials"], str(j))
    s, j = app.post("/api/update/check", token=None)
    check("Prüfung läuft über den Proxy", s == 200 and j["update_available"] is True, str(j.get("error")))
    plog = http("GET", "http://127.0.0.1:9200/__log")[1]
    check("Proxy hat die API-Anfrage gesehen", any("github.invalid:9100/repos/Org/public/releases/latest" in u for u in plog), str(plog))
    check("Proxy-Einstellung ohne Token ändern nicht möglich", app.post("/api/update/settings", {"proxy": ""}, token="falsch")[0] == 401)
    app.stop()
    app = App(tmp, extra=["--update-api", api])
    check("Proxy bleibt nach dem Neustart gespeichert", app.get("/api/update")[1]["proxy"] == "http://127.0.0.1:9200")
    # Proxy mit Anmeldung: Zugangsdaten werden nie angezeigt
    s, j = app.post("/api/update/settings", {"proxy": "http://bob:geheim@127.0.0.1:9201"})
    check("Proxy-Zugangsdaten werden in der Anzeige verborgen", s == 200 and "geheim" not in json.dumps(j) and j["proxy_has_credentials"] and j["proxy"] == "http://***@127.0.0.1:9201", str(j))
    s, j = app.post("/api/update/check", token=None)
    check("Proxy mit Anmeldung funktioniert", s == 200 and j["update_available"] is True, str(j.get("error")))
    s, j = app.post("/api/update/settings", {"proxy": "http://bob:falsch@127.0.0.1:9201"})
    s, j = app.post("/api/update/check", token=None)
    check("falsche Proxy-Zugangsdaten werden gemeldet", s == 502 and "407" in j.get("error", ""), str(j.get("error")))
    check("Zugangsdaten stehen nicht im Log", "geheim" not in (tmp / "app.log").read_text() and "falsch@" not in (tmp / "app.log").read_text())
    s, j = app.post("/api/update/settings", {"proxy": ""})
    check("Proxy zurücksetzen", s == 200 and j["proxy"] == "", str(j))
    app.stop()
    # Umgebungs-Proxy (HTTP_PROXY) gilt standardmäßig; 'direct' ignoriert ihn
    shutil.rmtree(data, ignore_errors=True)
    env = {"HTTP_PROXY": "http://127.0.0.1:9200", "http_proxy": "http://127.0.0.1:9200"}
    app = App(tmp, extra=["--update-api", api, "--update-repo", "Org/public"], env=env)
    s, j = app.post("/api/update/check", token=None)
    check("Umgebungs-Proxy wird standardmäßig verwendet", s == 200 and j["update_available"] is True, str(j.get("error")))
    app.post("/api/update/settings", {"proxy": "direct"})
    check("'direct' ignoriert den Umgebungs-Proxy", app.post("/api/update/check", token=None)[0] == 502)
    app.stop()
    shutil.rmtree(data, ignore_errors=True)
    app = App(tmp, token=None)
    app.stop()
    proxy.terminate(); proxy_auth.terminate()

    # --- Sperre und nur-anzeigen --------------------------------------------------------
    app = App(tmp, extra=["--update-lock", "--update-notify-only"])
    j = app.get("/api/update")[1]
    check("update-lock und notify-only werden angezeigt", j["lock"] and j["notify_only"] and not j["can_install"], str(j))
    check("gesperrt: Einstellungen nicht änderbar", app.post("/api/update/settings", {"repo": "A/b"})[0] == 403)
    check("notify-only: Installation verweigert", app.post("/api/update/install")[0] == 403)
    app.stop()

    # --- Automatische Installation --------------------------------------------------------
    shutil.rmtree(upd, ignore_errors=True)
    (data / "settings.json").unlink(missing_ok=True)  # im Web-Interface gespeicherte Werte würden --update-auto überstimmen
    app = App(tmp, extra=["--update-auto", "--update-check-hours", "1", "--update-first-check-secs", "1"])
    end = time.time() + 15
    while time.time() < end and not (upd / "pending.deb").exists():
        time.sleep(0.3)
    check("Auto-Update lädt und übergibt das Paket", (upd / "pending.deb").exists())
    app.stop()
    (upd / "pending.deb").unlink(missing_ok=True)

    # --- Ohne Helfer keine Installation ----------------------------------------------------
    (tmp / "helper").unlink()
    app = App(tmp)
    j = app.get("/api/update")[1]
    check("ohne Update-Helfer: nur Hinweis, keine Installation", j["can_install"] is False)
    s, j = app.post("/api/update/install")
    check("Installation ohne Helfer wird abgelehnt", s == 400 and "nur mit" in j.get("error", ""), str(j))
    check("dabei wird nichts geladen", not (upd / "pending.deb").exists())
    app.stop()


if __name__ == "__main__":
    main()
