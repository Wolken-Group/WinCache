#!/usr/bin/env python3
"""Minimaler HTTP-Weiterleitungs-Proxy für Tests (nur GET in Absolut-Form, protokolliert die Zugriffe).

Aufruf: python3 tests/mock_proxy.py <Port> [Benutzer:Kennwort] [Name=IP]
(Name=IP: dieser Rechnername wird auf die IP umgeleitet, damit Tests einen nicht auflösbaren Namen verwenden können)
GET /__log liefert die weitergeleiteten URLs als JSON.
"""
import base64, http.server, json, sys, urllib.request

LOG = []
AUTH = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None
ALIAS = dict([sys.argv[3].split("=", 1)]) if len(sys.argv) > 3 and "=" in sys.argv[3] else {}


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/__log":
            body = json.dumps(LOG).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if AUTH:
            want = "Basic " + base64.b64encode(AUTH.encode()).decode()
            if self.headers.get("proxy-authorization") != want:
                self.send_response(407)
                self.send_header("proxy-authenticate", 'Basic realm="proxy"')
                self.send_header("content-length", "0")
                self.end_headers()
                return
        LOG.append(self.path)
        url = self.path
        for name, ip in ALIAS.items():
            url = url.replace("//" + name, "//" + ip, 1)
        req = urllib.request.Request(url, headers={k: v for k, v in self.headers.items()
                                                         if k.lower() not in ("proxy-authorization", "proxy-connection")})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data = r.read()
                self.send_response(r.status)
                for k, v in r.headers.items():
                    if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                        self.send_header(k, v)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        except Exception as e:
            self.send_response(502)
            self.send_header("content-length", "0")
            self.end_headers()


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
