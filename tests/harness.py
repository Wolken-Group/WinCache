"""Gemeinsames Testgerüst: eigene PostgreSQL-Datenbank je Instanz, Start im Einrichtungsmodus, Zugriff über die Web-API.

Voraussetzung: ein PostgreSQL-Server mit einem Benutzer, der Datenbanken anlegen darf, und das Programm `psql`.
Verbindung über WINCACHE_TEST_PG, z. B. postgresql://postgres:postgres@127.0.0.1:5432/postgres
"""
import http.client
import json
import os
import pathlib
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = os.environ.get("WINCACHE_BIN") or str(ROOT / "target" / "release" / "wincache")
PG = urllib.parse.urlparse(os.environ.get("WINCACHE_TEST_PG", "postgresql://wincache:testpw@127.0.0.1:5432/postgres"))
PG_ENV = dict(os.environ, PGPASSWORD=PG.password or "")

instances = []
extra_procs = []


def psql(sql, db="postgres"):
    r = subprocess.run(
        ["psql", "-X", "-qtA", "-v", "ON_ERROR_STOP=1", "-h", PG.hostname, "-p", str(PG.port or 5432),
         "-U", PG.username, "-d", db, "-c", sql],
        env=PG_ENV, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"psql: {r.stderr.strip()}")
    return r.stdout.strip()


def spawn(args, **kw):
    p = subprocess.Popen(args, **kw)
    extra_procs.append(p)
    return p


def wait_http(port, path="/healthz", secs=15):
    end = time.time() + secs
    while time.time() < end:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            c.request("GET", path)
            r = c.getresponse()
            r.read()
            c.close()
            if r.status < 500:
                return True
        except OSError:
            time.sleep(0.1)
    return False


def request(port, method, path, headers=None, body=None, timeout=30):
    """(Status, Header, Rohdaten)"""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    raw = r.read()
    h = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, h, raw


class Session:
    """Web-API mit Cookie, wie ein Browser."""

    def __init__(self, port):
        self.port = port
        self.cookie = ""

    def call(self, method, path, body=None, headers=None):
        h = {"X-WinCache": "1", "Content-Type": "application/json"} if method != "GET" else {}
        h.update(headers or {})
        if self.cookie:
            h["Cookie"] = self.cookie
        data = json.dumps(body).encode() if body is not None else (b"{}" if method != "GET" else None)
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        c.request(method, "/api" + path, body=data, headers=h)
        r = c.getresponse()
        raw = r.read()
        for k, v in r.getheaders():
            if k.lower() == "set-cookie":
                kv = v.split(";")[0]
                self.cookie = "" if kv.endswith("=") else kv
        c.close()
        try:
            return r.status, json.loads(raw)
        except ValueError:
            return r.status, raw

    get = lambda self, path, **kw: self.call("GET", path, **kw)
    post = lambda self, path, body=None, **kw: self.call("POST", path, body, **kw)


class Instance:
    """Ein WinCache-Prozess mit eigener Datenbank und eigenem Datenverzeichnis."""

    def __init__(self, tmp, port=18080, settings=None, env=None, args=(), origin="http://127.0.0.1:9000", start=True):
        self.tmp = pathlib.Path(tmp)
        self.port, self.admin_port = port, port + 1
        self.data = self.tmp / "data"
        self.db = f"wc_test_{os.getpid()}_{random.randrange(10**6)}"
        self.env = dict(os.environ, WINCACHE_UPSTREAM_BASE=origin)
        self.env.pop("WINCACHE_DB_PASSWORD", None)   # das Kennwort kommt aus der verschlüsselten database.json
        self.env.pop("HTTP_PROXY", None)
        self.env.pop("http_proxy", None)
        self.env.update(env or {})
        self.args = list(args)
        self.p = None
        self.log = self.tmp / "out.log"
        self.session = Session(self.admin_port)
        psql(f'CREATE DATABASE "{self.db}"')
        instances.append(self)
        self.data.mkdir(parents=True, exist_ok=True)
        pwfile = self.tmp / "dbpass.txt"
        pwfile.write_bytes(b"\xef\xbb\xbf" + (PG.password or "").encode() + b"\r\n")   # wie vom Windows-Installer geschrieben
        env = dict(self.env)
        r = subprocess.run([BIN, "--data-dir", str(self.data), "db-setup", "--host", PG.hostname, "--port", str(PG.port or 5432),
                            "--database", self.db, "--user", PG.username, "--sslmode", "disable", "--password-file", str(pwfile)],
                           env=env, capture_output=True, text=True)
        pwfile.unlink()
        if r.returncode != 0:
            raise SystemExit("db-setup fehlgeschlagen: " + r.stdout + r.stderr)
        base = {"cache_listen": f"127.0.0.1:{port}", "evict_grace_secs": 0, "sweep_secs": 3600, "update_check_hours": 0,
                "request_log": "all", "slice_kb": 1024}
        base.update(settings or {})
        self.seed(base)
        if start:
            self.start()

    def seed(self, settings):
        for k, v in settings.items():
            val = json.dumps(v).replace("'", "''")
            psql(f"INSERT INTO settings (key, value) VALUES ('{k}', '{val}'::jsonb) "
                 f"ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", self.db)

    def sql(self, q):
        return psql(q, self.db)

    def start(self, extra_args=()):
        out = open(self.log, "ab")
        self.p = subprocess.Popen([BIN, "--data-dir", str(self.data), "--admin-listen", f"127.0.0.1:{self.admin_port}"]
                                  + self.args + list(extra_args), env=self.env, stdout=out, stderr=out, cwd=self.tmp)
        if not wait_http(self.admin_port):
            raise SystemExit("WinCache startet nicht:\n" + self.log.read_text(errors="replace")[-2000:])

    def stop(self):
        if self.p and self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()
        self.p = None

    def restart(self, **kw):
        self.stop()
        self.start(**kw)

    def logtext(self):
        return self.log.read_text(errors="replace")

    # Web-API im Einrichtungsmodus (Zugriff von localhost ohne Anmeldung)
    def api(self, method, path, body=None):
        return self.session.call(method, path, body)

    def get(self, path):
        return self.session.get(path)

    def post(self, path, body=None):
        return self.session.post(path, body)

    def set(self, **kw):
        s, j = self.post("/settings", {"settings": kw})
        assert s == 200, f"Einstellung {kw} abgelehnt: {s} {j}"
        return j

    def cache(self, path, **kw):
        return request(self.port, kw.pop("method", "GET"), path, **kw)


def cleanup():
    for i in instances:
        i.stop()
    for p in extra_procs:
        if p.poll() is None:
            p.terminate()
    for i in instances:
        try:
            psql(f'DROP DATABASE IF EXISTS "{i.db}" WITH (FORCE)')
        except Exception as e:  # noqa
            print("Aufräumen:", e, file=sys.stderr)


class Checker:
    def __init__(self):
        self.fails = []

    def __call__(self, name, cond, extra=""):
        print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if (extra and not cond) else ""), flush=True)
        if not cond:
            self.fails.append(name)

    def finish(self):
        print(f"\n{len(self.fails)} FEHLER" if self.fails else "\nalle Prüfungen bestanden")
        return 1 if self.fails else 0


def tmpdir(prefix):
    return pathlib.Path(tempfile.mkdtemp(prefix=prefix))


def rm(path):
    shutil.rmtree(path, ignore_errors=True)
