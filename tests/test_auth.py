#!/usr/bin/env python3
"""Integrationstest der Anmeldung: Einrichtungsmodus, Rollen, Sperre, Schreibschutz, Notausgänge (Mock-AD per LDAPS).

Aufruf: python3 -I tests/test_auth.py   (Programm: WINCACHE_BIN, Datenbank: WINCACHE_TEST_PG)
"""
import json, pathlib, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as H

check = H.Checker()
LDAP_PORT = 16360
STARTTLS_PORT = 16390
PW = "Passw0rd!"
BAD = "Wrong-Pw-9x!"


def login(port, user, pw=PW):
    s = H.Session(port)
    st, j = s.post("/login", {"user": user, "password": pw})
    return s, st, j


def main():
    tmp = H.tmpdir("wc-auth-")
    H.spawn([sys.executable, str(H.ROOT / "tests" / "mock_ldap.py"), "--port", str(LDAP_PORT), "--starttls-port", str(STARTTLS_PORT), "--dir", str(tmp / "ldap")])
    time.sleep(2.0)
    try:
        run(tmp)
    finally:
        H.cleanup()
        H.rm(tmp)
    sys.exit(check.finish())


def run(tmp):
    env = {"WINCACHE_LDAPS_PORT": str(LDAP_PORT), "WINCACHE_LDAP_PORT": str(STARTTLS_PORT)}
    inst = H.Instance(tmp, port=18280, env=env)
    port = inst.admin_port
    api = inst.session

    # --- Einrichtungsmodus ------------------------------------------------------------------
    s, j = api.get("/session")
    check("Einrichtungsmodus: von localhost ohne Anmeldung Administrator",
          s == 200 and j["setup_mode"] is True and j["authenticated"] is True and j["role"] == "admin", str(j))
    s, h, b = H.request(port, "GET", "/api/overview", headers={"Host": "cache.example.org"})
    check("Einrichtungsmodus: fremder Host-Header (z. B. über Reverse-Proxy) bekommt keinen Zugriff", s in (401, 403), str(s))
    s, h, b = H.request(port, "GET", "/api/settings", headers={"Host": "cache.example.org"})
    check("Einrichtungsmodus: fremder Host-Header sieht die Einstellungen nicht", s in (401, 403) and b"slice_kb" not in b, str(s))

    # --- Verbindungstest und Speichern ------------------------------------------------------
    base = {"login_domain": "firma.example", "login_server": "127.0.0.1", "login_connection": "ldaps",
            "login_verify_cert": False, "login_viewers": ["WinCache-Lesen"]}
    s, j = api.post("/login/test", base)
    check("Verbindungstest zum Domänencontroller (Zertifikat nicht geprüft)", s == 200 and j["ok"] is True, str(j))
    s, j = api.post("/login/test", dict(base, login_verify_cert=True))
    check("Verbindungstest mit Zertifikatsprüfung: selbstsigniertes Zertifikat wird abgelehnt", s == 200 and j["ok"] is False, str(j))
    s, j = api.post("/login/test", dict(base, login_server="127.0.0.1x"))
    check("Verbindungstest: ungültiger Servername wird abgelehnt oder scheitert", s == 400 or (s == 200 and j["ok"] is False), f"{s} {j}")
    s, j = api.post("/settings", {"settings": dict(base, login_verify_cert=True)})
    check("Speichern mit nicht erreichbarem/unvertrauenswürdigem DC wird verweigert (Aussperr-Schutz)", s == 400 and "aussperren" in json.dumps(j), f"{s} {j}")
    s, j = api.get("/session")
    check("… und der Einrichtungsmodus bleibt bestehen", s == 200 and j["setup_mode"] is True)
    st = dict(base, login_connection="signiert")
    s, j = api.post("/login/test", st)
    check("Verbindungstest mit StartTLS (Verbindungsart „signiert“, Port 389)", s == 200 and j["ok"] is True, str(j))
    s, j = api.post("/login/test", dict(st, login_verify_cert=True))
    check("StartTLS mit Zertifikatsprüfung: selbstsigniertes Zertifikat wird abgelehnt", s == 200 and j["ok"] is False, str(j))
    s, j = api.post("/settings", {"settings": st})
    check("Anmeldung mit StartTLS speichern (DC erreichbar)", s == 200, f"{s} {j}")

    # --- Danach: keine Anmeldung, kein Zugriff ----------------------------------------------
    anon = H.Session(port)
    s, j = anon.get("/session")
    check("danach: Einrichtungsmodus beendet, ohne Anmeldung nicht angemeldet", s == 200 and not j["authenticated"] and not j.get("setup_mode"), str(j))
    for p in ["/overview", "/settings", "/clients", "/requests/live", "/logs", "/cache/objects"]:
        s, _ = anon.get(p)
        check(f"ohne Anmeldung gesperrt: {p}", s == 401, str(s))
    s, h, b = H.request(port, "GET", "/")
    check("Die Anmeldeseite (HTML) bleibt erreichbar", s == 200 and b"<html" in b.lower())

    # --- Anmeldung über StartTLS ----------------------------------------------------------------
    a1, stt, j = login(port, "alice")
    check("Anmeldung über StartTLS: Administrator", stt == 200 and j["role"] == "admin", f"{stt} {j}")
    _, stt, j = login(port, "bob")
    check("Anmeldung über StartTLS: Betrachter", stt == 200 and j["role"] == "viewer", f"{stt} {j}")
    _, stt, j = login(port, "erwin")
    check("Anmeldung über StartTLS: unbekanntes Konto abgelehnt", stt == 401, f"{stt} {j}")
    s, j = a1.post("/settings", {"settings": base})
    check("Umstellen auf LDAPS durch den angemeldeten Administrator", s == 200 and "login_connection" in j.get("changed", []), f"{s} {j}")

    # --- Anmeldungen ---------------------------------------------------------------------------
    alice, st, j = login(port, "alice")
    check("Administrator (Domain Admins): Anmeldung", st == 200 and j["role"] == "admin" and j["display"] == "Alice Admin", f"{st} {j}")
    check("Sitzungscookie gesetzt", alice.cookie.startswith("WCSitzung="))
    _, _, hh = None, None, None
    s, hdrs, _b = H.request(port, "POST", "/api/login", headers={"Content-Type": "application/json", "X-WinCache": "1"},
                            body=json.dumps({"user": "alice", "password": PW}).encode())
    cookie_hdr = [v for k, v in [("set-cookie", hdrs.get("set-cookie", ""))] if v][0]
    check("Cookie: HttpOnly und SameSite=Strict", "HttpOnly" in cookie_hdr and "SameSite=Strict" in cookie_hdr, cookie_hdr)
    for name in ["alice@firma.example", "FIRMA\\alice"]:
        _, st, j = login(port, name)
        check(f"Anmeldung auch als {name}", st == 200 and j["role"] == "admin", f"{st} {j}")
    bob, st, j = login(port, "bob")
    check("Betrachter (Gruppe WinCache-Lesen): Anmeldung", st == 200 and j["role"] == "viewer", f"{st} {j}")
    _, st, j = login(port, "carol")
    check("Benutzer ohne Rolle: kein Zugriff (403)", st == 403, f"{st} {j}")
    _, st, j1 = login(port, "dave")
    check("deaktiviertes Konto: 401", st == 401, f"{st} {j1}")
    _, st, j2 = login(port, "erwin")
    check("unbekanntes Konto: 401", st == 401, f"{st} {j2}")
    _, st, j3 = login(port, "alice", BAD)
    check("falsches Kennwort: 401, gleiche Meldung wie bei unbekanntem Konto", st == 401 and j3 == j2 == j1, f"{j1} {j2} {j3}")
    check("Fehlermeldung nennt das Kennwort nicht", PW not in json.dumps(j3) and BAD not in json.dumps(j3))

    # --- Rollen -----------------------------------------------------------------------------------
    s, j = alice.get("/session")
    check("Sitzung: Administrator", s == 200 and j["authenticated"] and j["role"] == "admin" and j["account"], str(j))
    s, j = bob.get("/overview")
    check("Betrachter darf lesen", s == 200 and "live" in j, str(s))
    s, j = bob.get("/settings")
    check("Betrachter sieht die Einstellungen", s == 200, str(s))
    s, j = bob.post("/settings", {"settings": {"slice_kb": 512}})
    check("Betrachter darf nichts ändern (403)", s == 403, f"{s} {j}")
    s, j = bob.post("/cache/clear")
    check("Betrachter darf den Cache nicht leeren (403)", s == 403, str(s))
    s, j = bob.post("/update/install")
    check("Betrachter darf keine Updates installieren (403)", s == 403, str(s))
    s, j = alice.post("/settings", {"settings": {"max_age_days": 20}})
    check("Administrator darf ändern", s == 200 and "max_age_days" in j.get("changed", []), f"{s} {j}")
    s, j = alice.get("/settings")
    secrets = json.dumps(j)
    check("Einstellungen zeigen keine Kennwörter oder Token", "update_token\":" not in secrets.replace("update_token_set", "") and PW not in secrets)

    # --- Schreibschutz (CSRF) ---------------------------------------------------------------------
    h = {"Content-Type": "application/json", "Cookie": alice.cookie}
    s, _h, b = H.request(port, "POST", "/api/settings", headers=h, body=b'{"settings":{"max_age_days":21}}')
    check("Schreiben ohne X-WinCache-Kopfzeile -> 403", s == 403, str(s))
    s, _h, b = H.request(port, "POST", "/api/settings", headers=dict(h, **{"X-WinCache": "1", "Origin": "http://evil.example"}),
                         body=b'{"settings":{"max_age_days":21}}')
    check("Schreiben mit fremdem Origin -> 403", s == 403, str(s))
    s, _h, b = H.request(port, "POST", "/api/settings", headers=dict(h, **{"X-WinCache": "1", "Origin": f"http://127.0.0.1:{port}"}),
                         body=b'{"settings":{"max_age_days":21}}')
    check("Schreiben mit eigenem Origin -> 200", s == 200, f"{s} {b[:100]}")
    s, j = alice.get("/settings")
    check("Wert wurde nur beim erlaubten Schreiben geändert", j["settings"]["max_age_days"] == 21, str(j["settings"]["max_age_days"]))

    # --- Sperre nach Fehlversuchen ---------------------------------------------------------------
    for _ in range(5):
        login(port, "bob", BAD)
    _, st, j = login(port, "bob", PW)
    check("nach 5 Fehlversuchen: Konto vorübergehend gesperrt (429)", st == 429, f"{st} {j}")
    _, st, j = login(port, "alice")
    check("andere Konten sind nicht betroffen", st == 200, f"{st} {j}")
    s, j = bob.get("/overview")
    check("bestehende Sitzung des gesperrten Kontos bleibt gültig", s == 200)

    # --- Abmelden ---------------------------------------------------------------------------------
    cookie_before = alice.cookie
    s, j = alice.post("/logout")
    check("Abmelden", s == 200)
    s, _h, _b = H.request(port, "GET", "/api/overview", headers={"Cookie": cookie_before})
    check("Sitzung nach dem Abmelden ungültig", s == 401, str(s))

    # --- Protokoll ---------------------------------------------------------------------------------
    adm, st, j = login(port, "alice")
    end = time.time() + 15            # das Protokoll wird alle 5 s in die Datenbank geschrieben
    while True:
        s, lg = adm.get("/logs?audit=1&level=3")
        text = json.dumps(lg, ensure_ascii=False)
        if "Einstellungen geändert" in text or time.time() > end:
            break
        time.sleep(0.5)
    check("Audit-Protokoll: Anmeldungen und Änderungen stehen drin", s == 200 and "alice" in text.lower() and "Einstellungen geändert" in text, text[:300])
    check("Protokoll enthält keine Kennwörter", PW not in text and BAD not in text, text[:200])
    check("Protokoll nennt den Anmeldeort (Client-IP) bei Fehlversuchen", "127.0.0.1" in text, text[:300])

    # --- Neustart: Sitzungen weg, Einstellungen bleiben ------------------------------------------
    inst.restart()
    s, _h, _b = H.request(port, "GET", "/api/overview", headers={"Cookie": adm.cookie})
    check("nach Neustart: Sitzungen sind ungültig", s == 401, str(s))
    _, st, j = login(port, "alice")
    check("nach Neustart: Anmeldung weiterhin möglich (Einstellungen in der Datenbank)", st == 200, f"{st} {j}")

    # --- Notausgänge ---------------------------------------------------------------------------------
    inst.stop()
    inst.start(["--admins", "FIRMA\\bob"])
    _, st, j = login(port, "bob")
    check("--admins: das angegebene Konto wird Administrator", st == 200 and j["role"] == "admin", f"{st} {j}")
    _, st, j = login(port, "carol")
    check("--admins: andere ohne Rolle bleiben draußen", st == 403, f"{st} {j}")
    inst.stop()
    r = H.subprocess.run([H.BIN, "--data-dir", str(inst.data), "--reset-login"], env=inst.env, capture_output=True, text=True, timeout=60)
    check("--reset-login beendet sich erfolgreich", r.returncode == 0, r.stdout + r.stderr)
    inst.start()
    api2 = H.Session(port)
    s, j = api2.get("/session")
    check("--reset-login: wieder Einrichtungsmodus", s == 200 and j["setup_mode"] is True and j["authenticated"], str(j))
    s, j = api2.get("/settings")
    check("--reset-login: andere Einstellungen bleiben erhalten", s == 200 and j["settings"]["max_age_days"] == 21 and j["settings"]["login_domain"] == "", str(j["settings"])[:200])

    # --- Admin-Port: nur HTTPS erzwingen, Weiterleitung ------------------------------------------
    s, j = api2.post("/settings", {"settings": dict(base, login_only_https=True)})
    check("Anmeldung nur über HTTPS erlaubt: speicherbar", s == 200, f"{s} {j}")
    _, st, j = login(port, "alice")
    check("von localhost bleibt die Anmeldung per HTTP für den Notfall möglich", st in (200, 403), f"{st} {j}")


main()
