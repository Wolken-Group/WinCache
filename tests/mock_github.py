#!/usr/bin/env python3
"""Minimaler GitHub-API-Mock für die Update-Tests (Releases, Assets, SHA256SUMS)."""
import hashlib, http.server, json, socketserver, sys, urllib.parse

TOKEN = "tok123"
state = {"version": "0.2.0", "pre_version": "0.3.0-dev", "corrupt": False, "nosums": False,
         "foreign": False, "redirect": False, "sig": "", "log": []}


def genuine(name):
    return (f"inhalt von {name}\n".encode()) * 2000


def served(name):
    d = genuine(name)
    if state["corrupt"] and name.endswith(".deb"):
        d = d[:-1] + b"X"
    return d


def asset_names(ver):
    d = ver.replace("-", ".")
    names = [f"wincache_{d}_amd64.deb", f"wincache_{d}_arm64.deb", f"WinCache-Setup-{ver}.exe"]
    if not state["nosums"]:
        names.append("SHA256SUMS")
        if state["sig"]:
            names.append("SHA256SUMS.sig")
    return names


def sums_text(ver):
    d = ver.replace("-", ".")
    out = ""
    for n in (f"wincache_{d}_amd64.deb", f"wincache_{d}_arm64.deb", f"WinCache-Setup-{ver}.exe"):
        out += f"{hashlib.sha256(genuine(n)).hexdigest()}  {n}\n"
    return out.encode()


def body_of(name):
    if name == "SHA256SUMS.sig":
        return state["sig"].encode()
    return sums_text(name_ver[name]) if name == "SHA256SUMS" else served(name)


name_ver = {}


def release(base, ver, prerelease):
    assets = []
    for n in asset_names(ver):
        name_ver[n] = ver
        data = sums_text(ver) if n == "SHA256SUMS" else state["sig"].encode() if n == "SHA256SUMS.sig" else served(n)
        host = "http://localhost:9100" if state["foreign"] else base
        assets.append({"name": n, "size": len(data), "url": f"{host}/repos/ORG/releases/assets/{n}",
                       "browser_download_url": f"{base}/download/{n}"})
    return {"tag_name": f"v{ver}", "name": f"WinCache {ver}", "body": f"Änderungen in {ver}\n- etwas Neues",
            "html_url": f"https://github.com/ORG/releases/tag/v{ver}", "draft": False, "prerelease": prerelease,
            "published_at": "2026-12-18T10:00:00Z", "assets": assets}


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, body=b"", ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def js(self, obj, code=200):
        self.send(code, json.dumps(obj).encode())

    def do_POST(self):
        self.do_GET()

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/__log":
            return self.js(state["log"])
        if u.path == "/__reset":
            state["log"].clear()
            return self.js({})
        if u.path == "/__set":
            for k, v in q.items():
                cur = state[k]
                state[k] = (v[0] == "1") if isinstance(cur, bool) else v[0]
            return self.js({})

        auth = self.headers.get("Authorization")
        state["log"].append({"path": self.path, "auth": auth, "accept": self.headers.get("Accept"),
                             "ua": self.headers.get("User-Agent")})
        base = f"http://{self.headers.get('Host')}"

        if u.path.startswith("/download/"):
            name = u.path[len("/download/"):]
            return self.send(200, body_of(name), "application/octet-stream")

        parts = u.path.strip("/").split("/")
        if len(parts) >= 3 and parts[0] == "repos":
            repo = f"{parts[1]}/{parts[2]}"
            if repo == "Org/private":
                if auth is None:
                    return self.js({"message": "Not Found"}, 404)
                if auth != f"Bearer {TOKEN}":
                    return self.js({"message": "Bad credentials"}, 401)
            elif repo != "Org/public":
                return self.js({"message": "Not Found"}, 404)
            rest = parts[3:]
            fix = lambda r: json.loads(json.dumps(r).replace("ORG", repo))
            if rest == ["releases", "latest"]:
                return self.js(fix(release(base, state["version"], False)))
            if rest == ["releases"]:
                return self.js(fix([release(base, state["pre_version"], True),
                                    release(base, state["version"], False)]))
            if len(rest) == 3 and rest[:2] == ["releases", "assets"]:
                name = rest[2]
                if "application/octet-stream" not in (self.headers.get("Accept") or ""):
                    return self.js({"name": name})
                if state["redirect"]:
                    return self.send(302, b"", "text/plain", {"Location": f"{base}/download/{name}"})
                return self.send(200, body_of(name), "application/octet-stream")
        self.js({"message": "Not Found"}, 404)


class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    S(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 9100), H).serve_forever()
