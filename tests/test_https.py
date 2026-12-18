#!/usr/bin/env python3
"""Integrationstest HTTPS: Zertifikat erzeugen, HTTPS-Port des Caches, Web-Interface über HTTPS, Notausgang --no-https.

Aufruf: python3 -I tests/test_https.py   (Programm: WINCACHE_BIN, Datenbank: WINCACHE_TEST_PG)
"""
import hashlib, http.client, json, os, pathlib, socket, ssl, subprocess, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as H

check = H.Checker()
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
ORIGIN = "cacheHostOrigin=dl.delivery.mp.microsoft.com"
LDAP_PORT = 16361


def https(port, method, path, headers=None, body=None):
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=30, context=CTX)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    raw = r.read()
    h = {k.lower(): v for k, v in r.getheaders()}
    der = c.sock.getpeercert(binary_form=True)
    c.close()
    return r.status, h, raw, der


def main():
    tmp = H.tmpdir("wc-https-")
    H.spawn([sys.executable, str(H.ROOT / "tests" / "mock_origin.py"), "9000"])
    H.spawn([sys.executable, str(H.ROOT / "tests" / "mock_ldap.py"), "--port", str(LDAP_PORT), "--dir", str(tmp / "ldap")])
    time.sleep(2.0)
    try:
        run(tmp)
    finally:
        H.cleanup()
        H.rm(tmp)
    sys.exit(check.finish())


def run(tmp):
    inst = H.Instance(tmp, port=18380, env={"WINCACHE_LDAPS_PORT": str(LDAP_PORT), "WINCACHE_TLS_REFRESH_SECS": "1"},
                      settings={"allow_hosts": ["dl.delivery.mp.microsoft.com"]})
    api, admin = inst.session, inst.admin_port

    s, j = api.get("/tls")
    check("zu Beginn kein Zertifikat", s == 200 and not j["certificate"], str(j))
    s, j = api.post("/settings", {"settings": {"admin_https": True}})
    check("HTTPS fürs Web-Interface ohne Zertifikat wird abgelehnt", s == 400, f"{s} {j}")
    s, j = api.post("/settings", {"settings": {"cache_tls_listen": "127.0.0.1:18443"}})
    check("HTTPS-Port ohne Zertifikat wird abgelehnt", s == 400, f"{s} {j}")
    s, j = api.post("/tls/generate", {"names": []})
    check("selbstsigniertes Zertifikat ohne Namen wird abgelehnt", s == 400, f"{s} {j}")
    s, j = api.post("/tls/upload", {"cert_pem": "Unsinn", "key_pem": "Unsinn"})
    check("ungültiges PEM wird abgelehnt", s == 400, f"{s} {j}")
    s, j = api.post("/tls/generate", {"names": ["localhost", "127.0.0.1"], "days": 30})
    cert = j.get("certificate") if s == 200 else None
    check("selbstsigniertes Zertifikat erzeugt", bool(cert) and "localhost" in json.dumps(cert), f"{s} {str(j)[:300]}")
    fp = (cert or {}).get("fingerprint", "")

    # --- HTTPS-Port des Cache-Servers ---------------------------------------------------------
    s, j = api.post("/settings", {"settings": {"cache_tls_listen": "127.0.0.1:18443"}})
    check("HTTPS-Port des Caches wird ohne Neustart geöffnet", s == 200, f"{s} {j}")
    time.sleep(0.5)
    s, h, b, der = https(18443, "GET", "/healthz")
    check("HTTPS-Cache: /healthz", s == 200 and b == b"ok", str(s))
    fp_srv = hashlib.sha256(der).hexdigest()
    check("HTTPS-Cache liefert das erzeugte Zertifikat", fp.replace(":", "").lower() == fp_srv or fp_srv[:16] in fp.replace(":", "").lower(), f"{fp} / {fp_srv}")
    s, h, b, _ = https(18443, "GET", f"/filestreamingservice/files/abc/big.bin?P1=tok&{ORIGIN}", headers={"Range": "bytes=5000000-5000999"})
    check("HTTPS-Cache: Range-Abruf über TLS (MISS)", s == 206 and len(b) == 1000 and h.get("x-cache") == "MISS", f"{s} {h.get('x-cache')}")
    s, h, b, _ = https(18443, "GET", f"/filestreamingservice/files/abc/big.bin?P1=tok&{ORIGIN}", headers={"Range": "bytes=5000000-5000999"})
    check("HTTPS-Cache: zweiter Abruf = HIT", s == 206 and h.get("x-cache") == "HIT", f"{s} {h.get('x-cache')}")
    s, h, b = H.request(18380, "GET", f"/filestreamingservice/files/abc/big.bin?P1=tok&{ORIGIN}", headers={"Range": "bytes=5000000-5000999"})
    check("derselbe Cache ist gleichzeitig per HTTP erreichbar (HIT)", s == 206 and h.get("x-cache") == "HIT", f"{s} {h.get('x-cache')}")
    try:
        c = socket.create_connection(("127.0.0.1", 18443), timeout=3)
        c.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        c.settimeout(3)
        got = c.recv(200)
        c.close()
    except OSError:
        got = b""
    check("Klartext auf dem HTTPS-Port wird nicht bedient", not got.startswith(b"HTTP/1.1 200"), str(got[:60]))

    # --- Web-Interface über HTTPS -----------------------------------------------------------------------
    s, j = api.post("/settings", {"settings": {"admin_https": True}})
    check("HTTPS fürs Web-Interface aktivieren", s == 200, f"{s} {j}")
    time.sleep(0.8)
    s, h, b, der = https(admin, "GET", "/api/session")
    check("Web-Interface antwortet per HTTPS", s == 200 and b"setup_mode" in b, f"{s} {b[:100]}")
    s, h, b, _ = https(admin, "GET", "/")
    check("Web-Interface: HTML per HTTPS", s == 200 and b"<html" in b.lower())
    check("Sicherheitsheader (CSP, nosniff)", "content-security-policy" in h and h.get("x-content-type-options") == "nosniff", str(h))
    check("kein HSTS (bei selbstsignierten Zertifikaten würde es Browser aussperren)", "strict-transport-security" not in h, str(h))
    s, hp, b = H.request(admin, "GET", "/api/session")
    check("von localhost bleibt Klartext für den Notfall erreichbar", s == 200, str(s))

    # --- Anmeldung über HTTPS: Cookie mit Secure --------------------------------------------------------------------
    s, j = api.post("/settings", {"settings": {"login_domain": "firma.example", "login_server": "127.0.0.1", "login_connection": "ldaps",
                                              "login_verify_cert": False, "login_viewers": ["WinCache-Lesen"]}})
    check("Anmeldung einrichten (über das Einrichtungs-Sitzungsobjekt per HTTP)", s == 200, f"{s} {j}")
    s, h, b, _ = https(admin, "POST", "/api/login", headers={"Content-Type": "application/json", "X-WinCache": "1"},
                       body=json.dumps({"user": "alice", "password": "Passw0rd!"}).encode())
    ck = h.get("set-cookie", "")
    check("Anmeldung über HTTPS: Cookie ist Secure, HttpOnly, SameSite=Strict", s == 200 and "Secure" in ck and "HttpOnly" in ck and "SameSite=Strict" in ck, f"{s} {ck}")
    s, h, b = H.request(admin, "POST", "/api/login", headers={"Content-Type": "application/json", "X-WinCache": "1"},
                        body=json.dumps({"user": "alice", "password": "Passw0rd!"}).encode())
    check("Anmeldung per HTTP von localhost: Cookie ohne Secure", s == 200 and "Secure" not in h.get("set-cookie", ""), f"{s} {h.get('set-cookie')}")
    cookie = h.get("set-cookie", "").split(";")[0]

    # --- Zertifikat in Benutzung nicht löschbar ------------------------------------------------------------------------
    adm = H.Session(admin)
    adm.cookie = cookie
    s, j = adm.call("DELETE", "/tls", {})
    check("Zertifikat in Benutzung kann nicht gelöscht werden", s == 400, f"{s} {j}")
    s, j = adm.post("/settings", {"settings": {"admin_https": False, "cache_tls_listen": ""}})
    check("HTTPS wieder abschalten", s == 200, f"{s} {j}")
    time.sleep(0.8)
    try:
        https(18443, "GET", "/healthz")
        closed = False
    except OSError:
        closed = True
    check("HTTPS-Port des Caches ist wieder geschlossen", closed)
    s, j = adm.call("DELETE", "/tls", {})
    check("danach lässt sich das Zertifikat löschen", s == 200 and not j["certificate"], f"{s} {j}")

    # --- Zertifikat aus PEM-Dateien (statt Web-Interface) ---------------------------------------------------------------------
    pem = tmp / "pem"
    pem.mkdir()
    cert_f, key_f = pem / "cert.pem", pem / "key.pem"

    def mkcert(cn, mode=0o600):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", str(key_f), "-out", str(cert_f), "-subj", f"/CN={cn}", "-days", "30",
                        "-addext", f"subjectAltName=DNS:{cn},IP:127.0.0.1"], check=True, capture_output=True)
        os.chmod(key_f, mode)
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_f.read_text())).hexdigest()

    def served_fp():
        try:
            return hashlib.sha256(https(18443, "GET", "/healthz")[3]).hexdigest()
        except (OSError, ssl.SSLError, http.client.HTTPException):
            return None

    def wait_fp(want, secs=15):
        end = time.time() + secs
        while time.time() < end:
            if served_fp() == want:
                return True
            time.sleep(0.3)
        return False

    s, j = adm.post("/settings", {"settings": {"tls_source": "files", "tls_cert_file": str(cert_f), "tls_key_file": str(key_f)}})
    check("PEM-Dateien: fehlende Datei wird abgelehnt", s == 400 and "nicht gefunden" in json.dumps(j, ensure_ascii=False), f"{s} {j}")
    s, j = adm.post("/settings", {"settings": {"tls_source": "files", "tls_cert_file": "relativ/cert.pem"}})
    check("PEM-Dateien: relativer Pfad wird abgelehnt", s == 400, f"{s} {j}")
    s, j = adm.post("/settings", {"settings": {"tls_source": "gibtsnicht"}})
    check("unbekannte Zertifikatsquelle wird abgelehnt", s == 400, f"{s} {j}")
    s, j = adm.post("/settings", {"settings": {"tls_source": "store", "tls_store_match": "x"}})
    check("Zertifikatsspeicher ist unter Linux nicht wählbar", s == 400, f"{s} {j}")
    fp1 = mkcert("pem1.example", mode=0o644)
    s, j = adm.post("/settings", {"settings": {"tls_source": "files", "tls_cert_file": str(cert_f), "tls_key_file": str(key_f)}})
    check("PEM-Dateien: für alle lesbarer Schlüssel wird abgelehnt", s == 400 and "alle Benutzer" in json.dumps(j, ensure_ascii=False), f"{s} {j}")
    os.chmod(key_f, 0o600)
    s, j = adm.post("/settings", {"settings": {"tls_source": "files", "tls_cert_file": str(cert_f), "tls_key_file": str(key_f),
                                               "cache_tls_listen": "127.0.0.1:18443"}})
    check("PEM-Dateien: Quelle und HTTPS-Port in einem Schritt", s == 200, f"{s} {j}")
    check("PEM-Dateien: der Cache liefert das Zertifikat aus der Datei", wait_fp(fp1), f"{served_fp()} / {fp1}")
    s, j = adm.get("/tls")
    check("PEM-Dateien: Anzeige nennt Quelle und Namen", s == 200 and j["certificate"]["source"] == "PEM-Datei"
          and j["status"]["source"] == "files" and "pem1.example" in j["certificate"]["names"], str(j)[:300])
    s, j = adm.post("/tls/generate", {"names": ["x.example"]})
    check("Erzeugen im Web-Interface ist bei Quelle „PEM-Dateien“ gesperrt", s == 400, f"{s} {j}")
    fp2 = mkcert("pem2.example")
    check("PEM-Dateien: erneuertes Zertifikat wird ohne Neustart übernommen", wait_fp(fp2), f"{served_fp()} / {fp2}")
    cert_f.write_text("kaputt")
    time.sleep(2.5)
    s, j = adm.get("/tls")
    check("PEM-Dateien: defekte Datei -> Fehler sichtbar, bisheriges Zertifikat bleibt", served_fp() == fp2 and j["status"]["error"], f"{served_fp()} {j.get('status')}")
    fp3 = mkcert("pem3.example")
    check("PEM-Dateien: repariert -> wieder übernommen, Fehler weg", wait_fp(fp3), f"{served_fp()} / {fp3}")
    s, j = adm.get("/tls")
    check("PEM-Dateien: Fehleranzeige ist verschwunden", not j["status"]["error"], str(j.get("status")))
    s, j = adm.post("/settings", {"settings": {"tls_source": "dashboard"}})
    check("Zurück auf das Web-Interface ohne dort hinterlegtes Zertifikat wird abgelehnt (HTTPS-Port in Benutzung)", s == 400, f"{s} {j}")
    s, j = adm.post("/settings", {"settings": {"tls_source": "dashboard", "cache_tls_listen": ""}})
    check("Zurück auf das Web-Interface (Standard)", s == 200, f"{s} {j}")
    time.sleep(0.8)
    check("danach ist der HTTPS-Port zu", served_fp() is None)
    s, j = adm.get("/tls")
    check("danach kein aktives Zertifikat", s == 200 and not j["certificate"] and j["status"]["source"] == "dashboard", str(j)[:200])

    # --- Neustart: Einstellungen und Zertifikat aus der Datenbank -------------------------------------------------------------
    s, j = adm.post("/tls/generate", {"names": ["127.0.0.1"], "days": 10})
    check("neues Zertifikat", s == 200, str(j)[:200])
    adm.post("/settings", {"settings": {"admin_https": True, "cache_tls_listen": "127.0.0.1:18443"}})
    inst.restart()
    time.sleep(0.5)
    s, h, b, _ = https(admin, "GET", "/api/session")
    check("nach Neustart: Web-Interface weiterhin per HTTPS", s == 200)
    s, h, b, _ = https(18443, "GET", "/healthz")
    check("nach Neustart: HTTPS-Port des Caches weiterhin offen", s == 200 and b == b"ok")

    # --- Notausgang --no-https --------------------------------------------------------------------------------------------------
    inst.stop()
    inst.start(["--no-https"])
    s, h, b = H.request(admin, "GET", "/api/session")
    check("--no-https: Web-Interface per Klartext", s == 200)
    try:
        https(admin, "GET", "/api/session")
        tls_up = True
    except (OSError, ssl.SSLError, http.client.HTTPException):
        tls_up = False
    check("--no-https: TLS auf dem Web-Port ist aus", not tls_up)
    try:
        https(18443, "GET", "/healthz")
        cache_tls_up = True
    except (OSError, ssl.SSLError, http.client.HTTPException):
        cache_tls_up = False
    check("--no-https: auch der HTTPS-Port des Caches bleibt zu", not cache_tls_up)
    s, h, b = H.request(18380, "GET", "/healthz")
    check("--no-https: der Cache per HTTP läuft weiter", s == 200 and b == b"ok")
    adm = H.Session(admin)
    adm.post("/login", {"user": "alice", "password": "Passw0rd!"})
    s, j = adm.get("/settings")
    check("Einstellungen zeigen den Notausgang an", s == 200 and j["info"]["emergency_no_https"] is True, str(j.get("info")))


main()
