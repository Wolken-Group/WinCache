#!/usr/bin/env python3
"""Range-fähiger Test-Ursprungsserver für den Cache-Server."""
import http.server, json, socketserver, sys, time, urllib.parse

PAT = bytes((i * 7 + 3) % 251 for i in range(251))
state = {"log": [], "ver": 0, "etag": '"v1"', "delay": 0.05}


def data(a, b, ver):
    n = b - a + 1
    pat = bytes((x + ver) % 251 for x in PAT)
    off = a % 251
    return (pat * ((off + n) // 251 + 2))[off:off + n]


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_HEAD(self):
        self.serve(False)

    def do_GET(self):
        self.serve(True)

    def reply_json(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def serve(self, body):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/__log":
            return self.reply_json(state["log"])
        if u.path == "/__reset":
            state["log"].clear()
            return self.reply_json({})
        if u.path == "/__set":
            if "ver" in q: state["ver"] = int(q["ver"][0])
            if "etag" in q: state["etag"] = q["etag"][0]
            if "delay" in q: state["delay"] = float(q["delay"][0])
            return self.reply_json({})
        state["log"].append({"path": self.path, "range": self.headers.get("Range"),
                             "host": self.headers.get("Host"), "if_range": self.headers.get("If-Range")})
        name = u.path.rsplit("/", 1)[-1]
        if name == "missing":
            msg = b"nope"
            self.send_response(404)
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            if body: self.wfile.write(msg)
            return
        size = 3_000_000 if name == "noranges.bin" else 100_000 if name.startswith("small") else 10_000_123
        rng = self.headers.get("Range")
        ifr = self.headers.get("If-Range")
        if ifr and ifr != state["etag"]:
            rng = None
        a, b, status = 0, size - 1, 200
        if rng and name != "noranges.bin" and rng.startswith("bytes="):
            s, e = rng[6:].split("-")
            a = int(s)
            b = min(int(e), size - 1) if e else size - 1
            status = 206
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(b - a + 1))
        self.send_header("ETag", state["etag"])
        self.send_header("Last-Modified", "Wed, 01 Jan 2025 00:00:00 GMT")
        self.send_header("Accept-Ranges", "bytes")
        if status == 206:
            self.send_header("Content-Range", f"bytes {a}-{b}/{size}")
        self.end_headers()
        if not body:
            return
        time.sleep(state["delay"])
        pos = a
        while pos <= b:
            end = min(pos + 65535, b)
            self.wfile.write(data(pos, end, state["ver"]))
            pos = end + 1


class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    request_queue_size = 128


if __name__ == "__main__":
    S(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 9000), H).serve_forever()
