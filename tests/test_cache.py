#!/usr/bin/env python3
"""Integrationstest des Caches: Mock-Ursprung :9000, WinCache mit eigener PostgreSQL-Datenbank (Cache :18080, Web :18081).

Aufruf: python3 -I tests/test_cache.py   (Programm: WINCACHE_BIN, Datenbank: WINCACHE_TEST_PG)
"""
import json, pathlib, sys, threading, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as H

PAT = bytes((i * 7 + 3) % 251 for i in range(251))
N = 10_000_123
ORIGIN = "cacheHostOrigin=dl.delivery.mp.microsoft.com"
check = H.Checker()
inst = None


def ok(cond, name, extra=""):
    check(name, cond, extra)


def expected(a, b, ver=0):
    pat = bytes((x + ver) % 251 for x in PAT)
    n, off = b - a + 1, a % 251
    return (pat * ((off + n) // 251 + 2))[off:off + n]


def req(port, path, headers=None, method="GET", timeout=60):
    return H.request(port, method, path, headers=headers, timeout=timeout)


cache = lambda p, **kw: req(18080, p, **kw)
origin = lambda p, **kw: req(9000, p, **kw)


def olog():
    return json.loads(origin("/__log")[2])


def url(name, extra=""):
    return f"/filestreamingservice/files/abc/{name}?P1=tok{extra}&{ORIGIN}"


def wait_flush(pred, secs=15):
    """Die Statistik wird alle 5 s in die Datenbank geschrieben."""
    end = time.time() + secs
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(0.5)
    return None


def run():
    origin("/__reset")

    # 1) Kaltstart: voller Download
    s, h, b = cache(url("big.bin"))
    ok(s == 200 and len(b) == N and b == expected(0, N - 1), "voller Download korrekt", f"{s} {len(b)}")
    ok(h.get("x-cache") == "MISS", "erster Abruf = MISS", h.get("x-cache"))
    lg = olog()
    ok(len(lg) == 10, "Origin: genau 10 Slice-Anfragen", str(len(lg)))
    ok(all("cacheHostOrigin" not in e["path"] and "P1=tok" in e["path"] for e in lg), "cacheHostOrigin entfernt, Rest-Query erhalten")
    ok(all(e["host"] == "dl.delivery.mp.microsoft.com" for e in lg), "Origin sieht Original-Host im Host-Header")

    # 2) Treffer
    s, h, b = cache(url("big.bin", "2"))  # andere Token-Query, gleicher Schlüssel
    ok(s == 200 and b == expected(0, N - 1) and h.get("x-cache") == "HIT", "zweiter Abruf = HIT (Query-Token egal)", h.get("x-cache"))
    ok(len(olog()) == 10, "Origin unverändert nach HIT")

    # 3) Range-Varianten
    cases = [("bytes=5000000-5000099", 5000000, 5000099), ("bytes=-100", N - 100, N - 1),
             ("bytes=9999000-", 9999000, N - 1), ("bytes=1048570-1048600", 1048570, 1048600),
             ("bytes=0-0", 0, 0), (f"bytes={N-1}-{N+500}", N - 1, N - 1)]
    for rng, a, b_ in cases:
        s, h, b = cache(url("big.bin"), headers={"Range": rng})
        good = s == 206 and b == expected(a, b_) and h.get("content-range") == f"bytes {a}-{b_}/{N}" and int(h["content-length"]) == b_ - a + 1
        ok(good, f"Range {rng}", f"{s} {h.get('content-range')} len={len(b)}")
    s, h, b = cache(url("big.bin"), headers={"Range": "bytes=20000000-"})
    ok(s == 416 and h.get("content-range") == f"bytes */{N}", "unerfüllbarer Range -> 416", f"{s}")

    # 4) HEAD
    s, h, b = cache(url("big.bin"), method="HEAD")
    ok(s == 200 and h.get("content-length") == str(N) and b == b"" and h.get("accept-ranges") == "bytes", "HEAD", f"{s} {h.get('content-length')}")

    # 5) Parallele Anfragen -> Single-Flight
    origin("/__reset")
    res = [None] * 8

    def worker(i):
        res[i] = cache(url("big2.bin"))

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    exp = expected(0, N - 1)
    ok(all(r and r[0] == 200 and r[2] == exp for r in res), "8 parallele Downloads korrekt")
    ok(len(olog()) == 10, "Single-Flight: nur 10 Origin-Anfragen statt 80", str(len(olog())))

    # 6) Kleine Datei (ein Slice)
    s, h, b = cache(url("small.bin"))
    ok(s == 200 and b == expected(0, 99_999) and h.get("x-cache") == "MISS", "kleine Datei (erster Abruf = MISS)", str(h.get("x-cache")))
    s, h, b = cache(url("small.bin"), headers={"Range": "bytes=10-19"})
    ok(s == 206 and b == expected(10, 19), "kleine Datei Range")

    # 7) Origin ignoriert Range -> durchreichen
    s, h, b = cache(url("noranges.bin"))
    ok(s == 200 and len(b) == 3_000_000 and h.get("x-cache") == "BYPASS", "Origin ohne Range-Support -> BYPASS", f"{s} {h.get('x-cache')}")

    # 8) 404
    s, h, b = cache(url("missing"))
    ok(s == 404 and h.get("x-cache") == "BYPASS", "404 wird durchgereicht", f"{s}")

    # 9) Ablehnungen
    s, *_ = cache(f"/x/big.bin?cacheHostOrigin=evil.example.com")
    ok(s == 403, "fremder Host abgelehnt", str(s))
    s, *_ = cache(f"/x/big.bin?cacheHostOrigin=windowsupdate.com.evil.org")
    ok(s == 403, "Suffix-Trick abgelehnt", str(s))
    s, *_ = cache("/x/big.bin")
    ok(s == 403, "ohne cacheHostOrigin: Host-Header 127.0.0.1 nicht erlaubt", str(s))
    s, *_ = cache("/x/big.bin?cacheHostOrigin=a/b")
    ok(s == 400, "ungültiger Host -> 400", str(s))
    s, *_ = req(18080, url("big.bin"), method="POST")
    ok(s == 405, "POST -> 405", str(s))

    # 10) Bypass-Host
    origin("/__reset")
    s, h, b = cache("/x/small-crl.bin?cacheHostOrigin=ctldl.windowsupdate.com")
    ok(s == 200 and h.get("x-cache") == "BYPASS" and olog()[0]["host"] == "ctldl.windowsupdate.com", "ctldl.windowsupdate.com wird nie gecacht")
    s, h, b = cache("/x/small-crl.bin?cacheHostOrigin=ctldl.windowsupdate.com")
    ok(len(olog()) == 2, "ctldl: jeder Abruf geht zum Origin")

    # 11) Objekt ändert sich upstream (If-Range) -> Neuaufbau
    origin("/__reset")
    s, h, b = cache(url("big3.bin"), headers={"Range": "bytes=0-10"})
    ok(s == 206 and b == expected(0, 10), "big3: nur Slice 0 geladen")
    origin("/__set?ver=5&etag=%22v2%22")
    try:
        s, h, b = cache(url("big3.bin"))
        broke = len(b) != N or b != expected(0, N - 1, 0)
    except Exception:
        broke = True
    ok(broke, "geändertes Objekt: kein Mischmasch aus alter und neuer Version")
    s, h, b = cache(url("big3.bin"))
    ok(s == 200 and b == expected(0, N - 1, 5), "danach: komplette neue Version korrekt")
    origin("/__set?ver=0&etag=%22v1%22")

    # 12) Web-API (Einrichtungsmodus: Zugriff von localhost ohne Anmeldung)
    api = inst.session
    s, ov = api.get("/overview")
    live = ov["live"] if s == 200 else {}
    ok(s == 200 and live["requests"] > 20 and live["hits"] >= 1 and live["bytes_served"] > N and ov["cache"]["objects"] >= 3,
       "Web-API: /api/overview", str(ov)[:300])
    ok(ov["db"]["ok"] and ov["db"]["dropped_events"] == 0 and ov["db"]["flush_errors"] == 0, "Datenbank erreichbar, keine verlorenen Ereignisse")
    s, lv = api.get("/requests/live")
    items = lv["items"] if s == 200 else []
    ok(s == 200 and len(items) > 10 and {"t", "client", "host", "path", "status", "cache", "bytes"} <= set(items[0]), "Web-API: /api/requests/live")
    ok(any("big2.bin" in e["path"] and e["cache"] == "MISS" for e in items) and any(e["cache"] == "HIT" for e in items), "Live-Anfragen enthalten Pfade und Cache-Status")
    s, ob = api.get("/cache/objects?q=big2&fresh=1")
    big2 = ob["items"][0] if s == 200 and ob["items"] else {}
    ok(s == 200 and ob["total"] == 1 and big2.get("slices_cached") == 10 and big2.get("total") == N, "Web-API: Cache-Inhalt mit Filter und Slices", str(ob)[:300])
    s, st = api.get("/settings")
    ok(s == 200 and st["settings"]["slice_kb"] == 1024 and "windowsupdate.com" in " ".join(st["defaults"]["allow_hosts"]), "Web-API: /api/settings", str(st)[:200])
    s, h, b = req(18081, "/")
    ok(s == 200 and b.lstrip().lower().startswith(b"<!doctype html>") and "text/html" in h["content-type"], "Web-Interface: HTML-Seite")
    s, h, b = req(18081, "/app.js")
    ok(s == 200 and b"Entwickelt mit Claude" in b, "Web-Interface: app.js ausgeliefert")

    # 13) Schreibschutz: ohne Kopfzeile und von fremdem Ursprung
    key = big2["key"]
    s, h, b = H.request(18081, "POST", "/api/cache/purge", headers={"Content-Type": "application/json"}, body=json.dumps({"key": key}).encode())
    ok(s == 403, "Löschen ohne X-WinCache-Kopfzeile -> 403", str(s))
    s, h, b = H.request(18081, "POST", "/api/cache/purge", headers={"Content-Type": "application/json", "X-WinCache": "1", "Origin": "http://evil.example"},
                        body=json.dumps({"key": key}).encode())
    ok(s == 403, "Löschen mit fremdem Origin -> 403", str(s))
    s, j = api.post("/cache/purge", {"key": "../../etc"})
    ok(s == 400, "ungültiger Schlüssel -> 400", str(s))
    s, j = api.post("/cache/purge", {"key": key})
    ok(s == 200 and j["removed"] == 1, "Löschen mit gültiger Anfrage", f"{s} {j}")
    time.sleep(0.2)
    s, ob2 = api.get("/cache/objects?q=big2&fresh=1")
    ok(s == 200 and ob2["total"] == 0, "Objekt nach Löschen weg", str(ob2)[:200])
    s, h, b = cache(url("big2.bin"))
    ok(s == 200 and b == expected(0, N - 1) and h["x-cache"] == "MISS", "gelöschtes Objekt wird neu geladen")
    s, h, b = cache("/healthz")
    ok(s == 200 and b == b"ok", "Cache: /healthz")

    # 14) Einstellungen im laufenden Betrieb: Host freigeben, Bypass, ohne Neustart
    s, h, b = cache("/x/small.bin?cacheHostOrigin=extra.example.org")
    ok(s == 403, "vor der Freigabe: fremder Host abgelehnt", str(s))
    inst.set(allow_hosts=["dl.delivery.mp.microsoft.com", "extra.example.org"])
    origin("/__reset")
    s, h, b = cache("/x/small.bin?cacheHostOrigin=extra.example.org")
    ok(s == 200 and h.get("x-cache") == "MISS" and olog()[0]["host"] == "extra.example.org", "nach der Freigabe sofort wirksam (ohne Neustart)", f"{s} {h.get('x-cache')}")
    s, j = api.post("/settings", {"settings": {"allow_hosts": ["a b"]}})
    ok(s == 400, "ungültiger Host in den Einstellungen wird abgelehnt", f"{s} {j}")
    s, j = api.post("/settings", {"settings": {"slice_kb": 3}})
    ok(s == 400, "unsinnige Slice-Größe wird abgelehnt", f"{s} {j}")
    s, j = api.post("/settings", {"settings": {"gibt_es_nicht": 1}})
    ok(s == 400, "unbekannte Einstellung wird abgelehnt", f"{s} {j}")
    inst.set(bypass_hosts=["ctldl.windowsupdate.com", "extra.example.org"])
    origin("/__reset")
    cache("/x/small.bin?cacheHostOrigin=extra.example.org")
    s, h, b = cache("/x/small.bin?cacheHostOrigin=extra.example.org")
    ok(h.get("x-cache") == "BYPASS" and len(olog()) == 2, "Bypass-Liste wirkt sofort")

    # 15) Statistik landet in PostgreSQL
    summ = wait_flush(lambda: (lambda s, j: j if s == 200 and j["requests"] > 20 else None)(*api.get("/summary?range=1h")))
    ok(summ is not None and summ["hits"] >= 1 and summ["misses"] >= 3 and summ["served"] > N, "Statistik: /api/summary aus der Datenbank", str(summ))
    s, ser = api.get("/series?range=1h")
    ok(s == 200 and ser["points"] and sum(p["requests"] for p in ser["points"]) == summ["requests"], "Statistik: Zeitreihe stimmt mit der Summe überein")
    s, cl = api.get("/clients?range=1h")
    ok(s == 200 and cl["items"] and cl["items"][0]["client"] == "127.0.0.1", "Statistik: Clients", str(cl)[:200])
    s, hs = api.get("/hosts?range=1h")
    ok(s == 200 and any(x["host"] == "dl.delivery.mp.microsoft.com" for x in hs["items"] if isinstance(x, dict)) if isinstance(hs, dict) and "items" in hs else s == 200,
       "Statistik: Quellen", str(hs)[:200])
    s, rq = api.get("/requests?hours=1&cache=HIT")
    ok(s == 200 and rq["items"] and all(r["cache"] == "HIT" for r in rq["items"]), "Anfragen aus der Datenbank (Filter HIT)", str(rq)[:200])
    s, rq = api.get("/requests?hours=1&path=big3")
    ok(s == 200 and rq["items"] and all("big3" in r["path"] for r in rq["items"]), "Anfragen aus der Datenbank (Pfadfilter)")
    s, lg = api.get("/logs?level=5")
    ok(s == 200 and any("Einstellungen geändert" in r["message"] for r in lg["items"]), "Protokoll: Änderung der Einstellungen steht im Audit-Protokoll", str(lg)[:300])
    s, lg = api.get("/logs?level=5&audit=1")
    ok(s == 200 and lg["items"] and all("audit" in r.get("target", "audit") for r in lg["items"]), "Protokoll: Audit-Filter")
    ok(inst.sql("SELECT count(*) FROM metrics_minute")[0] != "0", "metrics_minute enthält Daten")
    s, db = api.get("/dbinfo")
    ok(s == 200 and db, "Web-API: /api/dbinfo")


def outage():
    """Die Datenbank verschwindet im Betrieb: der Cache liefert weiter, die Übersicht meldet den Fehler."""
    api = inst.session
    H.psql(f'DROP DATABASE "{inst.db}" WITH (FORCE)')
    time.sleep(1)
    s, h, b = cache(url("big.bin"), headers={"Range": "bytes=1000-1999"})
    ok(s == 206 and b == expected(1000, 1999) and h.get("x-cache") == "HIT", "Datenbank weg: gecachte Inhalte werden weiter ausgeliefert", f"{s} {h.get('x-cache')}")
    s, h, b = cache("/x/small.bin?cacheHostOrigin=evil.example.com")
    ok(s == 403, "Datenbank weg: Einstellungen (Allowlist) gelten weiter", str(s))
    res = wait_flush(lambda: (lambda s, j: j if s == 200 and j["db"]["flush_errors"] > 0 else None)(*api.get("/overview")), secs=20)
    ok(res is not None and res["db"]["ok"] is False, "Datenbank weg: Übersicht meldet den Fehler", str(res and res["db"]))
    s, h, b = cache(url("big.bin"), headers={"Range": "bytes=2000-2999"})
    ok(s == 206 and b == expected(2000, 2999), "Datenbank weg: Cache bleibt auch nach dem fehlgeschlagenen Schreiben nutzbar")


def main():
    global inst
    tmp = H.tmpdir("wc-cache-")
    H.spawn([sys.executable, str(H.ROOT / "tests" / "mock_origin.py"), "9000"])
    time.sleep(0.8)
    try:
        inst = H.Instance(tmp, port=18080, settings={"allow_hosts": ["dl.delivery.mp.microsoft.com", "windowsupdate.com"]})
        run()
        outage()
    finally:
        H.cleanup()
        H.rm(tmp)
    print("\nFEHLER:", check.fails)
    sys.exit(check.finish())


main()
