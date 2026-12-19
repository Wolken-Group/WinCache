#!/usr/bin/env python3
"""Robustheit und Eingabevalidierung am Cache-Port: ungültige Hosts, Pfad-Tricks, Umleitungs-/SSRF-Versuche, Range-Fehler,
fehlerhafte und übergroße Anfragen, langsame Clients. Der Prozess darf nie abstürzen, der Ursprung nie einen fremden Host sehen.

Mock-Ursprung :9000, WinCache :18080/:18081.
"""
import json, pathlib, socket, subprocess, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as H

check = H.Checker()
GOOD = "dl.delivery.mp.microsoft.com"


def raw(data, port=18080, read=True, timeout=5):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(data if isinstance(data, bytes) else data.encode("latin1"))
        if not read:
            return b""
        out = b""
        try:
            while True:
                c = s.recv(65536)
                if not c:
                    break
                out += c
                if b"\r\n\r\n" in out and len(out) > 200:
                    break
        except socket.timeout:
            pass
        return out
    finally:
        s.close()


def status(resp):
    try:
        return int(resp.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return 0


def olog():
    return json.loads(H.request(9000, "GET", "/__log")[2])


def run():
    tmp = H.tmpdir("wc-robust-")
    try:
        H.spawn([sys.executable, "-I", str(pathlib.Path(__file__).resolve().parent / "mock_origin.py"), "9000"], stderr=subprocess.DEVNULL)
        assert H.wait_http(9000, "/__log")
        H.request(9000, "GET", "/__set?delay=0")
        inst = H.Instance(tmp, settings={"request_log": "off"})
        H.request(9000, "GET", "/__reset")

        def req(line, host=GOOD, extra="", body=""):
            return raw(f"{line}\r\nHost: {host}\r\n{extra}Connection: close\r\n\r\n{body}")

        bad_hosts = ["evil.com", "microsoft.com.evil.com", "evil.com/.microsoft.com", "a b.microsoft.com", "x.microsoft.com@evil.com",
                     "127.0.0.1", "localhost", "169.254.169.254", "[::1]", "microsoft.com%00.evil.com", ".microsoft.com", "-.evil.com"]
        for h in bad_hosts:
            r = req(f"GET /f/x.bin?cacheHostOrigin={h} HTTP/1.1", host="127.0.0.1")
            check(f"cacheHostOrigin={h!r} abgewiesen", status(r) in (400, 403), r[:40])
            r = req("GET /f/x.bin HTTP/1.1", host=h)
            check(f"Host-Header {h!r} abgewiesen", status(r) in (400, 403), r[:40])
        check("kein Aufruf des Ursprungs durch abgewiesene Hosts", olog() == [], str(olog()[:2]))

        for m in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"):
            r = req(f"{m} /f/x.bin?cacheHostOrigin={GOOD} HTTP/1.1", extra="Content-Length: 0\r\n")
            check(f"Methode {m} abgewiesen (405)", status(r) == 405, r[:40])
        r = raw(f"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
        check("CONNECT wird nicht ausgeführt", status(r) in (0, 400, 403, 405), r[:40])
        r = raw(f"GET http://evil.com/x HTTP/1.1\r\nHost: {GOOD}\r\nConnection: close\r\n\r\n")
        check("absolute URI mit fremdem Host: nur erlaubter Host wird benutzt", all(e["host"] == GOOD for e in olog()), str(olog()[-1:]))

        # Pfad-Tricks bleiben auf dem erlaubten Host
        for p in ("/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "//evil.com/x", "/f/..;/x", "/f/%00/x", "/f/\u00e4.bin".encode("utf-8").decode("latin1")):
            r = req(f"GET {p}?cacheHostOrigin={GOOD} HTTP/1.1")
            check(f"Pfad {p!r}: keine Server-Antwort mit Dateiinhalt", b"root:" not in r and status(r) in (200, 206, 400, 404, 502), r[:40])
        check("Ursprung sah nur den erlaubten Host", all(e["host"] == GOOD for e in olog()))

        # Range-Fehler
        H.request(18080, "GET", f"/f/rng.bin?cacheHostOrigin={GOOD}")
        for rg, ok in (("bytes=0-0", 206), ("bytes=-1", 206), ("bytes=10000122-", 206), ("bytes=10000123-", 416), ("bytes=5-1", 200),
                       ("bytes=abc", 200), ("bytes=0-1,5-9", 200), ("bytes=18446744073709551615-", 416), ("bytes=-18446744073709551615", 206),
                       ("bytes=0-18446744073709551615", 206), ("bytes=-0", 416), ("items=1-2", 200), ("bytes=", 200), ("bytes=--5", 200)):
            r = req(f"GET /f/rng.bin?cacheHostOrigin={GOOD} HTTP/1.1", extra=f"Range: {rg}\r\n")
            check(f"Range {rg!r} -> {ok}", status(r) == ok, r[:40])

        # fehlerhafte und übergroße Anfragen
        r = raw("GARBAGE\r\n\r\n")
        check("Müll als Anfrage: 400", status(r) in (0, 400), r[:40])
        r = raw(f"GET /{'a' * 70000}?cacheHostOrigin={GOOD} HTTP/1.1\r\nHost: x\r\n\r\n")
        check("zu lange Anfragezeile abgewiesen", status(r) in (0, 400, 414, 431), r[:40])
        r = req(f"GET /f/x.bin?cacheHostOrigin={GOOD} HTTP/1.1", extra="".join(f"X-{i}: v\r\n" for i in range(500)))
        check("500 Header abgewiesen", status(r) in (0, 400, 431), r[:40])
        r = raw(f"GET /f/x.bin?cacheHostOrigin={GOOD} HTTP/1.1\r\nHost: {GOOD}\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n")
        check("Transfer-Encoding zusammen mit Content-Length: kein Schmuggel", status(r) in (0, 200, 400, 404, 405, 502), r[:40])
        r = raw(b"GET /\xff\xfe?cacheHostOrigin=" + GOOD.encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n")
        check("ungültige Bytes im Pfad", status(r) in (0, 400), r[:40])
        check("Verbindung mit nur Zeilenvorschub", status(raw("\r\n\r\n")) in (0, 400))
        check("Prozess läuft nach allen Fehlanfragen", inst.p.poll() is None)

        # langsamer Client (Slowloris): Verbindung wird vom Server nach dem Kopf-Zeitlimit beendet, andere Clients werden bedient
        socks = []
        for _ in range(200):
            s = socket.create_connection(("127.0.0.1", 18080), timeout=3)
            s.sendall(b"GET /f/x.bin HTTP/1.1\r\nHost: x\r\n")
            socks.append(s)
        t = time.time()
        s2 = H.request(18080, "GET", "/healthz")[0]
        check("während 200 halboffener Anfragen weiter erreichbar", s2 == 200 and time.time() - t < 2)
        for s in socks:
            s.close()
        r = H.request(18080, "GET", f"/f/rng.bin?cacheHostOrigin={GOOD}")
        check("danach Cache normal", r[0] == 200)
        check("Prozess läuft weiter", inst.p.poll() is None)

        # Zeitlimit beim Senden: ein Client, der nichts liest, wird getrennt
        inst.set(client_write_timeout_secs=2)
        H.request(18080, "GET", f"/f/rng.bin?cacheHostOrigin={GOOD}")
        sl = socket.socket()
        sl.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sl.connect(("127.0.0.1", 18080))
        sl.sendall(f"GET /f/rng.bin?cacheHostOrigin={GOOD} HTTP/1.1\r\nHost: {GOOD}\r\n\r\n".encode())
        time.sleep(6)
        sl.settimeout(3)
        got = 0
        try:
            while True:
                c = sl.recv(1 << 20)
                if not c:
                    break
                got += len(c)
        except (socket.timeout, ConnectionError):
            pass
        sl.close()
        check("Client ohne Lesefortschritt wird nach dem Zeitlimit getrennt (nicht die ganze Datei gesendet)", got < 10_000_000, str(got))
        r = H.request(18080, "GET", f"/f/rng.bin?cacheHostOrigin={GOOD}")
        check("danach Cache normal (Zeitlimit)", r[0] == 200 and len(r[2]) == 10_000_123, str(r[0]))
        inst.set(client_write_timeout_secs=120)

        # Limit je Client-Adresse
        inst.set(max_connections_per_ip=3)
        held = [socket.create_connection(("127.0.0.1", 18080), timeout=3) for _ in range(3)]
        time.sleep(0.3)
        extra = socket.create_connection(("127.0.0.1", 18080), timeout=3)
        extra.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        try:
            data = extra.recv(100)
        except ConnectionError:
            data = b""
        extra.close()
        check("vierte Verbindung derselben Adresse wird abgewiesen", data == b"", str(data[:30]))
        held[0].close()
        time.sleep(0.5)
        r = H.request(18080, "GET", "/healthz")
        check("nach dem Schließen wieder möglich", r[0] == 200, str(r[0]))
        for h in held[1:]:
            h.close()
        inst.set(max_connections_per_ip=0)
        check("Limit 0 = unbegrenzt", all(H.request(18080, "GET", "/healthz")[0] == 200 for _ in range(5)))
        s, j = inst.post("/settings", {"settings": {"max_connections_per_ip": -1}})
        check("ungültiger Wert wird abgelehnt", s == 400, str(j)[:100])

        # Web-Interface: Schreibzugriffe nur mit Sonderheader, fremder Ursprung wird abgewiesen
        for hdrs, name in (({}, "ohne Header"), ({"X-WinCache": "1", "Origin": "https://evil.example"}, "fremder Origin"),
                           ({"X-WinCache": "1", "Sec-Fetch-Site": "cross-site"}, "cross-site")):
            c = __import__("http.client").client.HTTPConnection("127.0.0.1", 18081, timeout=5)
            c.request("POST", "/api/settings", body=b"{}", headers=dict(hdrs, **{"Content-Type": "application/json"}))
            r = c.getresponse()
            r.read()
            check(f"Admin-POST {name} abgewiesen", r.status == 403, str(r.status))
        c = __import__("http.client").client.HTTPConnection("127.0.0.1", 18081, timeout=5)
        c.request("GET", "/api/overview", headers={"Host": "evil.example"})
        r = c.getresponse()
        r.read()
        check("Einrichtungsmodus: Zugriff mit fremdem Host-Header abgewiesen (DNS-Rebinding)", r.status in (401, 403), str(r.status))
        c.close()
        c = __import__("http.client").client.HTTPConnection("127.0.0.1", 18081, timeout=5)
        try:
            c.request("POST", "/api/login", body=b"x" * 5_000_000, headers={"X-WinCache": "1", "Content-Type": "application/json"})
            r = c.getresponse()
            r.read()
            check("übergroßer Login-Body abgewiesen", r.status in (400, 403, 413), str(r.status))
        except OSError:
            check("übergroßer Login-Body abgewiesen (Verbindung beendet)", True)
        check("Prozess läuft am Ende", inst.p.poll() is None)
        inst.stop()

        # Verbindungslimit: darüber hinaus wird abgewiesen, danach ist der Server sofort wieder erreichbar
        inst = H.Instance(tmp, settings={"request_log": "off", "max_connections": 100})
        socks = []
        for _ in range(250):
            try:
                socks.append(socket.create_connection(("127.0.0.1", 18080), timeout=3))
            except OSError:
                pass
        time.sleep(1)
        st, j = inst.get("/overview")
        lv = j.get("live", {}) if st == 200 else {}
        check("Verbindungslimit: nicht mehr als 100 (+1 Verwaltung) aktiv", lv.get("active_conns", 999) <= 101, str(lv.get("active_conns")))
        check("Verbindungslimit: Überzählige werden gezählt und abgewiesen", lv.get("conn_rejected", 0) >= 100, str(lv.get("conn_rejected")))
        check("Verwaltungsoberfläche bleibt bei voller Auslastung erreichbar", st == 200, str(st))
        for so in socks:
            so.close()
        time.sleep(1)
        r = raw(f"GET /healthz HTTP/1.1\r\nHost: {GOOD}\r\nConnection: close\r\n\r\n")
        check("nach dem Schließen wieder erreichbar", status(r) in (200, 404), r[:40])
        check("Prozess läuft nach Überlast", inst.p.poll() is None)
    finally:
        H.cleanup()
        H.rm(tmp)
    return check.finish()


if __name__ == "__main__":
    sys.exit(run())
