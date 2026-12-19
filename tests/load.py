#!/usr/bin/env python3
"""Lasttest: Durchsatz bei Treffern, kalter Start, viele Verbindungen, Range-Anfragen, Verbindungslimit, Grenzen (maximale Clients, RAM je Verbindung), Plattenfehler.

Aufruf: python3 -I tests/load.py [Abschnitt ...]   (ohne Angabe: alle)
Voraussetzungen: PostgreSQL (WINCACHE_TEST_PG), das Programm (WINCACHE_BIN) und das Lastwerkzeug `oha`
(cargo install oha). Der Ursprung ist der Mock-Server aus tests/mock_origin.py (ohne künstliche Verzögerung).
Der Abschnitt "platte" braucht root (tmpfs einhängen), alle anderen nicht. Die Zahlen hängen stark vom Rechner ab;
der Test dient dem Vergleich vor/nach Änderungen und dem Finden von Engpässen, nicht als Pass/Fail.
"""
import json, os, pathlib, shutil, subprocess, sys, time, resource

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as H

ROOT = pathlib.Path(__file__).resolve().parent
ORIGIN_Q = "cacheHostOrigin=dl.delivery.mp.microsoft.com"
PORT = 18080
OHA = shutil.which("oha") or str(pathlib.Path.home() / ".cargo/bin/oha")
SECS = os.environ.get("LOAD_SECS", "10")
results = []

try:
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 65536), hard))
except (ValueError, OSError):
    pass


def url(name, extra=""):
    return f"http://127.0.0.1:{PORT}/filestreamingservice/files/abc/{name}?P1=tok{extra}&{ORIGIN_Q}"


def oha(target, c, secs=SECS, headers=(), extra=()):
    cmd = [OHA, "--no-tui", "--output-format", "json", "-c", str(c)]
    if secs:
        cmd += ["-z", f"{secs}s"]
    if "nokeep" in extra:
        cmd.append("--disable-keepalive")
    for h in headers:
        cmd += ["-H", h]
    cmd += [x for x in extra if x != "nokeep"]
    cmd.append(target)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=int(float(secs or 60)) + 120)
    try:
        j = json.loads(r.stdout)
    except ValueError:
        return {"error": (r.stdout + r.stderr)[-500:]}
    s = j["summary"]
    lp = j.get("latencyPercentiles", {})
    return {
        "rps": round(s["requestsPerSec"]), "ok%": round(s["successRate"] * 100, 2),
        "MB/s": round(s.get("sizePerSec", 0) / 1e6), "avg_ms": round(s["average"] * 1000, 2),
        "p50_ms": round((lp.get("p50") or 0) * 1000, 2), "p99_ms": round((lp.get("p99") or 0) * 1000, 2),
        "max_ms": round(s["slowest"] * 1000, 1), "status": j.get("statusCodeDistribution"),
        "errors": j.get("errorDistribution"),
    }


def report(name, res):
    results.append((name, res))
    print(f"{name:52s} {json.dumps(res, ensure_ascii=False)}", flush=True)


def live(inst):
    s, j = inst.get("/overview")
    return j.get("live", {}) if s == 200 else {}


def rss_mb(inst):
    try:
        for line in open(f"/proc/{inst.p.pid}/status"):
            if line.startswith("VmRSS"):
                return round(int(line.split()[1]) / 1024)
    except OSError:
        pass
    return None


def fds(inst):
    try:
        return len(os.listdir(f"/proc/{inst.p.pid}/fd"))
    except OSError:
        return None


def start_origin():
    p = H.spawn([sys.executable, "-I", str(ROOT / "mock_origin.py"), "9000"], stderr=subprocess.DEVNULL)
    assert H.wait_http(9000, "/__log"), "Ursprung startet nicht"
    H.request(9000, "GET", "/__set?delay=0")
    return p


def new_inst(tmp, **settings):
    base = {"request_log": "off", "evict_grace_secs": 3600}
    base.update(settings)
    return H.Instance(tmp, port=PORT, settings=base)


def fetch(path, headers=None):
    return H.request(PORT, "GET", path, headers=headers, timeout=120)


def hits():
    tmp = H.tmpdir("wc-load-")
    inst = new_inst(tmp)
    try:
        # aufwärmen
        for n in ("small1.bin", "big.bin"):
            s, _, b = fetch(url(n))
            assert s == 200 and len(b) > 0, (n, s)
        print(f"-- Treffer (Prozess RSS vor Last: {rss_mb(inst)} MB, offene Dateien: {fds(inst)})")
        for c in (1, 16, 64, 256):
            report(f"Treffer 100 KB, {c} Verbindungen", oha(url("small1.bin"), c))
        for c in (4, 32, 128):
            report(f"Treffer 10 MB komplett, {c} Verbindungen", oha(url("big.bin"), c))
        report("HEAD (Metadaten), 64 Verbindungen", oha(url("small1.bin"), 64, extra=("-m", "HEAD")))
        report("Treffer 100 KB ohne Keep-Alive, 64", oha(url("small1.bin"), 64, extra=("nokeep",)))
        print(f"   RSS nach Last: {rss_mb(inst)} MB, offene Dateien: {fds(inst)}, live={live(inst)}")
    finally:
        inst.stop()
        H.rm(tmp)


def ranges():
    tmp = H.tmpdir("wc-load-")
    inst = new_inst(tmp)
    try:
        assert fetch(url("big.bin"))[0] == 200
        print("-- Range-Anfragen auf eine 10-MB-Datei (Slice 1 MiB)")
        for name, rng in (("1 MiB über Slice-Grenze", "bytes=1000000-2100000"), ("4 KiB", "bytes=5000000-5004095"),
                          ("Ende (Suffix 64 KiB)", "bytes=-65536"), ("Anfang 8 MiB", "bytes=0-8388607")):
            report(f"Range {name}, 64 Verbindungen", oha(url("big.bin"), 64, headers=(f"Range: {rng}",)))
        # Korrektheit unter Last
        s, h, b = fetch(url("big.bin"), {"Range": "bytes=1048570-1048590"})
        print(f"   Prüfung Slice-Grenze: Status {s}, {len(b)} Bytes, Content-Range {h.get('content-range')}")
    finally:
        inst.stop()
        H.rm(tmp)


def cold():
    tmp = H.tmpdir("wc-load-")
    inst = new_inst(tmp)
    try:
        print("-- Kalter Start: jede Anfrage ein neues Objekt (100 KB, Ursprung ohne Verzögerung)")
        pat = f"http://127.0.0.1:{PORT}/filestreamingservice/files/abc/small[a-f0-9]{{12}}[.]bin\\?P1=tok&{ORIGIN_Q}"
        for c in (16, 128):
            t0 = time.time()
            res = oha(pat, c, secs=SECS, extra=("--rand-regex-url",))
            report(f"Misses (neue Objekte), {c} Verbindungen", res)
            print(f"   Ursprungs-Anfragen: {len(json.loads(H.request(9000, 'GET', '/__log')[2]))}, active_fetches danach: "
                  f"{live(inst).get('active_fetches')}, RSS {rss_mb(inst)} MB")
            H.request(9000, "GET", "/__reset")
        print("-- Kalter Start: viele Clients holen gleichzeitig dieselbe neue 10-MB-Datei (Single-Flight)")
        H.request(9000, "GET", "/__reset")
        t0 = time.time()
        res = oha(url("herd.bin"), 200, secs=None, extra=("-n", "200"))
        n = len([e for e in json.loads(H.request(9000, "GET", "/__log")[2]) if "herd.bin" in e["path"]])
        report("Herde: 200 Clients gleichzeitig, 1 Objekt", dict(res, origin_requests=n, secs=round(time.time() - t0, 1)))
    finally:
        inst.stop()
        H.rm(tmp)


def conns():
    tmp = H.tmpdir("wc-load-")
    inst = new_inst(tmp, max_connections=5000)
    try:
        assert fetch(url("small1.bin"))[0] == 200
        print("-- Viele gleichzeitige Verbindungen (Limit 5000)")
        for c in (1000, 2500):
            report(f"Treffer 100 KB, {c} Verbindungen", oha(url("small1.bin"), c, secs="8"))
            print(f"   RSS {rss_mb(inst)} MB, offene Dateien {fds(inst)}, abgewiesen {live(inst).get('conn_rejected')}")
        # untätige Verbindungen halten
        import socket
        socks = []
        for _ in range(2900):
            try:
                socks.append(socket.create_connection(("127.0.0.1", PORT), timeout=3))
            except OSError:
                break
        time.sleep(1)
        st = fetch(url("small1.bin"))[0]
        print(f"   {len(socks)} untätige Verbindungen offen: aktive Verbindungen {live(inst).get('active_conns')}, "
              f"neue Anfrage -> {st}, RSS {rss_mb(inst)} MB")
        for s in socks:
            s.close()
        time.sleep(1)
        print(f"   nach dem Schließen: aktive Verbindungen {live(inst).get('active_conns')}")
        # Limit überschreiten
        inst.set(max_connections=100)
        time.sleep(1.5)
        socks = []
        for _ in range(400):
            try:
                socks.append(socket.create_connection(("127.0.0.1", PORT), timeout=3))
            except OSError:
                pass
        time.sleep(1)
        lv = live(inst)
        print(f"   Limit 100, 400 Verbindungen geöffnet: aktiv {lv.get('active_conns')}, abgewiesen {lv.get('conn_rejected')}")
        for s in socks:
            s.close()
        time.sleep(1)
        st = fetch(url("small1.bin"))[0]
        print(f"   nach dem Schließen wieder erreichbar: {st}; Verwaltungsoberfläche: {inst.get('/overview')[0]}")
    finally:
        inst.stop()
        H.rm(tmp)


def grenzen():
    """Maximale Zahl gleichzeitiger Clients: untätige Verbindungen stufenweise öffnen, RAM und Dateien je Verbindung messen."""
    import socket
    steps = [int(x) for x in os.environ.get("LOAD_STEPS", "1000,5000,10000,20000,40000").split(",")]
    tmp = H.tmpdir("wc-load-")
    inst = new_inst(tmp, max_connections=100000)
    socks = []
    try:
        assert fetch(url("small1.bin"))[0] == 200
        base = rss_mb(inst)
        print(f"-- Grenzen: Verbindungslimit 100000, Ausgangs-RSS {base} MB, Dateilimit Client {resource.getrlimit(resource.RLIMIT_NOFILE)[0]}")
        for target in steps:
            err = None
            while len(socks) < target:
                # Quelladresse wechseln, damit die Ports (je Adresse ~28 000) nicht ausgehen
                src = f"127.0.{2 + len(socks) // 20000}.1"
                try:
                    so = socket.socket()
                    so.bind((src, 0))
                    so.settimeout(5)
                    so.connect(("127.0.0.1", PORT))
                    socks.append(so)
                except OSError as e:
                    err = str(e)
                    so.close()
                    break
            time.sleep(1.5)
            st = fetch(url("small1.bin"))[0]
            r = rss_mb(inst)
            n = len(socks)
            kb = round((r - base) * 1024 / n) if n else 0
            print(f"   {n:6d} Verbindungen: aktiv {live(inst).get('active_conns')}, RSS {r} MB (~{kb} KB je Verbindung), "
                  f"offene Dateien {fds(inst)}, neue Anfrage -> {st}" + (f", Abbruch beim Öffnen: {err}" if err else ""))
            report(f"Grenzen {n}", {"conns": n, "rss_mb": r, "kb_per_conn": kb, "fds": fds(inst), "status": st})
            if err:
                break
    finally:
        for so in socks:
            so.close()
        inst.stop()
        H.rm(tmp)


def platte():
    if os.geteuid() != 0:
        print("-- Plattenfehler: übersprungen (braucht root für tmpfs)")
        return
    tmp = H.tmpdir("wc-load-")
    mnt = tmp / "small-disk"
    mnt.mkdir()
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=24m", "tmpfs", str(mnt)], check=True)
    inst = None
    try:
        inst = new_inst(tmp, cache_dir=str(mnt), max_size_mb=1000)
        print("-- Plattenfehler: Cache-Verzeichnis auf 24-MB-tmpfs, Objekte (10 MB) füllen die Platte")
        codes = {}
        for i in range(6):
            try:
                s, h, b = fetch(url(f"disk{i}.bin"))
                codes[f"disk{i}"] = (s, len(b))
            except Exception as e:  # abgebrochene Antwort
                codes[f"disk{i}"] = ("Abbruch", str(e)[:40])
        print("   Antworten bei voller Platte:", codes)
        print(f"   Prozess lebt: {inst.p.poll() is None}, RSS {rss_mb(inst)} MB, offene Dateien {fds(inst)}")
        s, h, b = fetch(url("disk0.bin"))
        print(f"   bereits gespeichertes Objekt weiter lieferbar: Status {s}, {len(b)} Bytes")
        print(f"   Health: {H.request(PORT, 'GET', '/healthz')[0]}, Verwaltung: {inst.get('/overview')[0]}")
        # Platz schaffen -> Erholung
        for f in list((mnt / "objects").rglob("*")):
            if f.is_file() and f.suffix == ".part":
                f.unlink()
        shutil.rmtree(mnt / "objects", ignore_errors=True)
        (mnt / "objects").mkdir()
        s, h, b = fetch(url("after.bin"))
        print(f"   nach dem Aufräumen: neues Objekt -> {s}, {len(b)} Bytes")
        # Verzeichnis verschwindet im Betrieb
        shutil.rmtree(mnt / "objects")
        s, h, b = fetch(url("gone.bin"))
        print(f"   Cache-Verzeichnis gelöscht: Antwort {s} ({len(b)} Bytes)")
        s, h, b = fetch(url("gone2.bin"))
        print(f"   zweiter Versuch: {s}; Prozess lebt: {inst.p.poll() is None}")
        print("   Log (Auszug):", [l for l in inst.logtext().splitlines() if "WARN" in l][-3:])
    finally:
        if inst:
            inst.stop()
        subprocess.run(["umount", "-l", str(mnt)])
        H.rm(tmp)


SECTIONS = {"treffer": hits, "range": ranges, "kalt": cold, "verbindungen": conns, "grenzen": grenzen, "platte": platte}

if __name__ == "__main__":
    want = sys.argv[1:] or list(SECTIONS)
    start_origin()
    try:
        for w in want:
            SECTIONS[w]()
    finally:
        H.cleanup()
