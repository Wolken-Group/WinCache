#!/usr/bin/env python3
"""Integrationstest Überwacher (--supervise, Windows-Aufgabenplanung): Neustart über das Web-Interface, Absturz, normales Ende.

Aufruf: python3 -I tests/test_supervise.py   (Programm: WINCACHE_BIN, Datenbank: WINCACHE_TEST_PG; nur Linux, braucht pgrep)
"""
import os, pathlib, signal, subprocess, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as H

check = H.Checker()


def children(pid):
    r = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True)
    return [int(x) for x in r.stdout.split()]


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def new_child(sup, old, secs):
    """Wartet auf einen anderen Unterprozess, der das Web-Interface bedient."""
    end = time.time() + secs
    while time.time() < end:
        kids = [c for c in children(sup) if c != old]
        if kids and H.wait_http(inst.admin_port, secs=1):
            return kids[0]
        time.sleep(0.3)
    return None


def run(tmp):
    global inst
    inst = H.Instance(tmp, port=18480, start=False)
    inst.start(extra_args=["--supervise"])
    sup = inst.p.pid
    kids = children(sup)
    check("Überwacher startet genau einen Unterprozess, der das Web-Interface bedient", len(kids) == 1 and H.wait_http(inst.admin_port), str(kids))
    child = kids[0]

    s, j = inst.session.post("/restart")
    check("Neustart angefordert", s == 200, f"{s} {j}")
    c2 = new_child(sup, child, 25)
    check("nach dem Neustart bedient ein neuer Unterprozess das Web-Interface", c2 is not None and c2 != child, f"{c2}")
    check("der Überwacher läuft weiter, der alte Unterprozess ist weg", inst.p.poll() is None and not alive(child))
    check("Einstellungen nach dem Neustart weiterhin vorhanden", inst.session.get("/overview")[0] == 200)

    os.kill(c2, signal.SIGKILL)
    c3 = new_child(sup, c2, 40)
    check("nach einem Absturz startet der Überwacher das Programm neu (mit Wartezeit)", c3 is not None and c3 != c2, f"{c3}")

    os.kill(c3, signal.SIGTERM)
    try:
        code = inst.p.wait(30)
    except subprocess.TimeoutExpired:
        code = None
    check("normales Ende des Programms beendet auch den Überwacher (Code 0)", code == 0, f"{code}")
    inst.p = None


def main():
    tmp = H.tmpdir("wc-sup-")
    H.spawn([sys.executable, str(H.ROOT / "tests" / "mock_origin.py"), "9000"])
    time.sleep(0.8)
    try:
        run(tmp)
    finally:
        if getattr(sys.modules[__name__], "inst", None) and inst.p:
            for c in children(inst.p.pid):
                try:
                    os.kill(c, signal.SIGKILL)
                except OSError:
                    pass
        H.cleanup()
        H.rm(tmp)
    sys.exit(check.finish())


inst = None
if __name__ == "__main__":
    main()
