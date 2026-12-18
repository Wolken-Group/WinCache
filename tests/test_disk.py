#!/usr/bin/env python3
"""Plattenfehler: Ist das Cache-Verzeichnis voll, werden Clients direkt vom Ursprung bedient (richtiger Inhalt, kein 502),
bereits gespeicherte Objekte bleiben lieferbar, und nach dem Aufräumen wird wieder gecacht.

Braucht tmpfs (root oder `sudo -n`); sonst wird der Test übersprungen. Mock-Ursprung :9000, WinCache :18080/:18081.
"""
import json, os, pathlib, shutil, subprocess, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as H

PAT = bytes((i * 7 + 3) % 251 for i in range(251))
N = 10_000_123
ORIGIN = "cacheHostOrigin=dl.delivery.mp.microsoft.com"
check = H.Checker()


def expected(a, b):
    n, off = b - a + 1, a % 251
    return (PAT * ((off + n) // 251 + 2))[off:off + n]


def url(name):
    return f"/filestreamingservice/files/abc/{name}?P1=tok&{ORIGIN}"


def sudo(*cmd):
    pre = [] if os.geteuid() == 0 else ["sudo", "-n"]
    return subprocess.run(pre + list(cmd), capture_output=True, text=True)


def run():
    tmp = H.tmpdir("wc-disk-")
    mnt = tmp / "small-disk"
    mnt.mkdir()
    r = sudo("mount", "-t", "tmpfs", "-o", "size=24m,mode=1777", "tmpfs", str(mnt))
    if r.returncode != 0:
        print("übersprungen: tmpfs nicht einhängbar:", r.stderr.strip())
        H.rm(tmp)
        return 0
    try:
        H.spawn([sys.executable, "-I", str(pathlib.Path(__file__).resolve().parent / "mock_origin.py"), "9000"],
                stderr=subprocess.DEVNULL)
        assert H.wait_http(9000, "/__log")
        H.request(9000, "GET", "/__set?delay=0")
        inst = H.Instance(tmp, settings={"cache_dir": str(mnt), "max_size_mb": 1000, "request_log": "off"})
        # 10-MB-Objekte: das dritte passt nicht mehr auf die 24-MB-Platte
        for i in range(5):
            s, h, b = H.request(18080, "GET", url(f"disk{i}.bin"), timeout=60)
            check(f"Objekt {i} bei fast voller Platte: 200 und richtiger Inhalt", s == 200 and b == expected(0, N - 1), f"{s} {len(b)}")
        s, h, b = H.request(18080, "GET", url("disk4.bin"), headers={"Range": "bytes=9000000-9999999"}, timeout=60)
        check("Range auf nicht speicherbares Objekt: 206 mit richtigem Inhalt", s == 206 and b == expected(9000000, 9999999), f"{s} {len(b)}")
        s, h, b = H.request(18080, "GET", url("disk0.bin"), timeout=60)
        check("gespeichertes Objekt bleibt lieferbar", s == 200 and b == expected(0, N - 1) and h.get("x-cache") == "HIT", f"{s} {h.get('x-cache')}")
        check("Prozess läuft weiter", inst.p.poll() is None)
        check("Health-Check weiter in Ordnung", H.request(18080, "GET", "/healthz")[0] == 200)
        ov = inst.get("/overview")
        check("Web-Interface meldet weiter", ov[0] == 200)
        # Platz schaffen -> es wird wieder gecacht
        shutil.rmtree(mnt / "objects", ignore_errors=True)
        (mnt / "objects").mkdir()
        s, h, b = H.request(18080, "GET", url("after.bin"), timeout=60)
        s2, h2, b2 = H.request(18080, "GET", url("after.bin"), timeout=60)
        check("nach dem Aufräumen wieder Cache-Treffer", s == 200 and s2 == 200 and b2 == expected(0, N - 1) and h2.get("x-cache") == "HIT", f"{h2.get('x-cache')}")
        # Verzeichnis verschwindet im Betrieb
        shutil.rmtree(mnt / "objects")
        s, h, b = H.request(18080, "GET", url("gone.bin"), timeout=60)
        check("Cache-Verzeichnis im Betrieb gelöscht: Anfrage wird bedient", s == 200 and b == expected(0, N - 1), f"{s}")
    finally:
        H.cleanup()
        sudo("umount", "-l", str(mnt))
        H.rm(tmp)
    return check.finish()


if __name__ == "__main__":
    sys.exit(run())
