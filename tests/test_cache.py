#!/usr/bin/env python3
"""Integrationstest: erwartet Mock-Origin auf :9000 und Cache-Server auf :18080 / Admin :18081 (Token 'secret')."""
import http.client, json, sys, threading

PAT = bytes((i * 7 + 3) % 251 for i in range(251))
N = 10_000_123
ORIGIN = "cacheHostOrigin=dl.delivery.mp.microsoft.com"
fails = 0


def expected(a, b, ver=0):
    pat = bytes((x + ver) % 251 for x in PAT)
    n, off = b - a + 1, a % 251
    return (pat * ((off + n) // 251 + 2))[off:off + n]


def req(port, path, headers=None, method="GET", timeout=60):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request(method, path, headers=headers or {})
    r = c.getresponse()
    body = r.read()
    h = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, h, body


cache = lambda p, **kw: req(18080, p, **kw)
admin = lambda p, **kw: req(18081, p, **kw)
origin = lambda p, **kw: req(9000, p, **kw)


def ok(cond, name, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))
    if not cond:
        fails += 1


def olog():
    return json.loads(origin("/__log")[2])


def url(name, extra=""):
    return f"/filestreamingservice/files/abc/{name}?P1=tok{extra}&{ORIGIN}"


def main():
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
    ok(s == 200 and b == expected(0, 99_999), "kleine Datei")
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

    # 12) Admin-API
    s, h, b = admin("/api/stats")
    st = json.loads(b)
    ok(s == 200 and st["requests"] > 20 and st["hits"] >= 1 and st["bytes_served"] > N and st["cache_objects"] >= 3, "Admin: /api/stats", str(st))
    s, h, b = admin("/api/requests")
    rq = json.loads(b)
    ok(s == 200 and len(rq) > 10 and {"t", "client", "host", "path", "status", "cache", "bytes"} <= set(rq[0]), "Admin: /api/requests")
    s, h, b = admin("/api/objects?q=big2")
    ob = json.loads(b)
    ok(s == 200 and ob["matching"] == 1 and ob["items"][0]["slices_cached"] == 10 and ob["items"][0]["total"] == N, "Admin: /api/objects Filter + Slices", str(ob)[:200])
    s, h, b = admin("/api/config")
    ok(s == 200 and "windowsupdate.com" in json.loads(b)["allowed"], "Admin: /api/config")
    s, h, b = admin("/")
    ok(s == 200 and b.startswith(b"<!DOCTYPE html>") and "text/html" in h["content-type"], "Admin: HTML-Seite")
    s, *_ = admin("/api/purge?key=" + ob["items"][0]["key"], method="POST")
    ok(s == 401, "Löschen ohne Token -> 401", str(s))
    s, *_ = admin("/api/purge?key=" + ob["items"][0]["key"], method="POST", headers={"x-admin-token": "falsch"})
    ok(s == 401, "Löschen mit falschem Token -> 401", str(s))
    s, *_ = admin("/api/purge?key=../../etc", method="POST", headers={"x-admin-token": "secret"})
    ok(s == 400, "ungültiger Schlüssel -> 400", str(s))
    s, *_ = admin("/api/purge?key=" + ob["items"][0]["key"], method="POST", headers={"x-admin-token": "secret"})
    ok(s == 200, "Löschen mit Token", str(s))
    ob2 = json.loads(admin("/api/objects?q=big2")[2])
    ok(ob2["matching"] == 0, "Objekt nach Löschen weg")
    s, h, b = cache(url("big2.bin"))
    ok(s == 200 and b == expected(0, N - 1) and h["x-cache"] == "MISS", "gelöschtes Objekt wird neu geladen")
    s, h, b = admin("/api/history")
    ok(s == 200 and isinstance(json.loads(b), list), "Admin: /api/history")
    s, h, b = cache("/healthz")
    ok(s == 200 and b == b"ok", "Cache: /healthz")

    print("\nFEHLER:", fails)
    sys.exit(1 if fails else 0)


main()
