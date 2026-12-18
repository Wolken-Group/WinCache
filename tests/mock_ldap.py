#!/usr/bin/env python3
"""Minimaler Active-Directory-Nachbau (LDAPS) für die Anmelde-Tests von WinCache.

Kann: Simple Bind (UPN oder DN), Suche (Base/OneLevel/Subtree, Filter and/or/not/equality/present), RootDSE,
tokenGroups und objectSid als Binärwerte. Das Zertifikat ist selbstsigniert (wird beim ersten Start erzeugt).

    python3 tests/mock_ldap.py --port 636 --starttls-port 389 --dir /tmp/ldapmock

Mit --starttls-port zusätzlich ein Port im Klartext, der StartTLS (Erweiterung 1.3.6.1.4.1.1466.20037) beherrscht.
"""
import argparse
import os
import socketserver
import ssl
import struct
import subprocess
import sys
import threading

DOMAIN_DN = "DC=firma,DC=example"
CONFIG_DN = "CN=Configuration," + DOMAIN_DN
DOMAIN_SID = (21, 1004336348, 1177238915, 682003330)
LOG = []


def sid_bin(rid, sub=DOMAIN_SID):
    parts = list(sub) + [rid]
    return struct.pack("<BB", 1, len(parts)) + (5).to_bytes(6, "big") + b"".join(struct.pack("<I", p) for p in parts)


def sid_text(rid, sub=DOMAIN_SID):
    return "S-1-5-" + "-".join(str(x) for x in list(sub) + [rid])


def b(x):
    return x if isinstance(x, bytes) else str(x).encode()


# ------------------------------------------------------------------ Verzeichnis
ENTRIES = {}


def add(dn, **attrs):
    e = {k.lower(): (v if isinstance(v, list) else [v]) for k, v in attrs.items()}
    e["_dn"] = dn
    ENTRIES[dn.lower()] = e
    return e


GROUPS = {"Domain Users": 513, "Domain Admins": 512, "Enterprise Admins": 519, "WinCache-Lesen": 1105, "Andere": 1106}
for name, rid in GROUPS.items():
    add(f"CN={name},CN=Users,{DOMAIN_DN}", objectClass=["top", "group"], objectCategory="group", cn=name,
        sAMAccountName=name, objectSid=sid_bin(rid))

USERS = {
    # sam: (Anzeigename, Kennwort, userAccountControl, Gruppen-RIDs)
    "alice": ("Alice Admin", "Passw0rd!", 512, [513, 512]),
    "bob": ("Bob Betrachter", "Passw0rd!", 512, [513, 1105]),
    "carol": ("Carol Ohnerolle", "Passw0rd!", 512, [513, 1106]),
    "dave": ("Dave Deaktiviert", "Passw0rd!", 514, [513, 512]),
}
PASSWORDS = {}
for i, (sam, (disp, pw, uac, rids)) in enumerate(USERS.items()):
    dn = f"CN={disp},CN=Users,{DOMAIN_DN}"
    add(dn, objectClass=["top", "person", "organizationalPerson", "user"], objectCategory="person", cn=disp,
        displayName=disp, sAMAccountName=sam, userPrincipalName=f"{sam}@firma.example",
        objectSid=sid_bin(1200 + i), userAccountControl=str(uac), tokenGroups=[sid_bin(r) for r in rids])
    PASSWORDS[dn.lower()] = (pw, uac)
add("CN=FIRMA,CN=Partitions," + CONFIG_DN, objectClass=["top", "crossRef"], nCName=DOMAIN_DN, nETBIOSName="FIRMA")
ROOTDSE = {"defaultnamingcontext": [DOMAIN_DN], "configurationnamingcontext": [CONFIG_DN],
           "dnshostname": ["dc01.firma.example"], "_dn": ""}


# ------------------------------------------------------------------ BER
def enc_len(n):
    if n < 128:
        return bytes([n])
    r = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(r)]) + r


def tlv(tag, content=b""):
    return bytes([tag]) + enc_len(len(content)) + content


def enc_int(n, tag=0x02):
    l = max(1, (n.bit_length() + 8) // 8)
    return tlv(tag, n.to_bytes(l, "big", signed=True))


def read_tlv(buf, pos):
    tag = buf[pos]
    pos += 1
    n = buf[pos]
    pos += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[pos:pos + k], "big")
        pos += k
    return tag, buf[pos:pos + n], pos + n


def items(content):
    out, pos = [], 0
    while pos < len(content):
        t, v, pos = read_tlv(content, pos)
        out.append((t, v))
    return out


def dec_int(v):
    return int.from_bytes(v, "big", signed=True)


def ldap_result(app_tag, code, msg=""):
    return tlv(app_tag, enc_int(code, 0x0A) + tlv(0x04) + tlv(0x04, msg.encode()))


# ------------------------------------------------------------------ Filter
def match_value(entry, attr, want):
    vals = entry.get(attr.lower(), [])
    if attr.lower() == "objectsid":
        w = want.decode(errors="replace")
        return any(("S-1-5-" + "-".join(str(x) for x in struct.unpack_from("<%dI" % v[1], v, 8))) == w for v in vals)
    return any(b(v).lower() == want.lower() for v in vals)


def eval_filter(t, v, entry):
    if t == 0xA0:
        return all(eval_filter(*x, entry) for x in items(v))
    if t == 0xA1:
        return any(eval_filter(*x, entry) for x in items(v))
    if t == 0xA2:
        return not eval_filter(*items(v)[0], entry)
    if t == 0xA3:
        (_, a), (_, val) = items(v)[:2]
        return match_value(entry, a.decode(), val)
    if t == 0x87:
        return v.decode().lower() in entry
    return True


def in_scope(dn, base, scope):
    dn_l, base_l = dn.lower(), base.lower()
    if scope == 0:
        return dn_l == base_l
    if not dn_l.endswith(base_l) or (base_l and dn_l != base_l and dn_l[-len(base_l) - 1] != ","):
        return False
    if scope == 2:
        return True
    rest = dn_l[: -len(base_l)].rstrip(",") if base_l else dn_l
    return dn_l != base_l and "," not in rest


# ------------------------------------------------------------------ Server
class Handler(socketserver.BaseRequestHandler):
    def read_msg(self):
        head = b""
        while len(head) < 2:
            c = self.request.recv(2 - len(head))
            if not c:
                return None
            head += c
        n = head[1]
        extra = b""
        if n & 0x80:
            k = n & 0x7F
            while len(extra) < k:
                c = self.request.recv(k - len(extra))
                if not c:
                    return None
                extra += c
            n = int.from_bytes(extra, "big")
        body = b""
        while len(body) < n:
            c = self.request.recv(n - len(body))
            if not c:
                return None
            body += c
        return head + extra + body

    def send(self, mid, op):
        self.request.sendall(tlv(0x30, enc_int(mid) + op))

    def handle(self):
        bound = None
        try:
            while True:
                raw = self.read_msg()
                if raw is None:
                    return
                _, body, _ = read_tlv(raw, 0)
                parts = items(body)
                mid = dec_int(parts[0][1])
                op_t, op_v = parts[1]
                if op_t == 0x60:  # Bind
                    f = items(op_v)
                    name = f[1][1].decode()
                    pw = f[2][1].decode()
                    code, msg = 49, "80090308: LdapErr: DSID-0C09044E, data 52e"
                    if name == "" and pw == "":
                        code, msg = 0, ""
                    else:
                        user = self.find_user(name)
                        if user and PASSWORDS[user["_dn"].lower()][0] == pw and not PASSWORDS[user["_dn"].lower()][1] & 2:
                            code, msg, bound = 0, "", user["_dn"]
                    LOG.append(("bind", name, code))
                    self.send(mid, ldap_result(0x61, code, msg))
                elif op_t == 0x63:  # Search
                    f = items(op_v)
                    base = f[0][1].decode()
                    scope = dec_int(f[1][1])
                    flt = f[6]
                    attrs = [a.decode() for _, a in items(f[7][1])]
                    LOG.append(("search", base, scope))
                    if bound is None and base != "":
                        self.send(mid, ldap_result(0x65, 1, "000004DC: LdapErr: DSID-0C090A37, comment: In order to perform this operation a successful bind must be completed"))
                        continue
                    cands = [ROOTDSE] if base == "" and scope == 0 else [
                        e for e in ENTRIES.values() if in_scope(e["_dn"], base, scope)]
                    for e in cands:
                        if base == "" or eval_filter(flt[0], flt[1], e):
                            self.send(mid, self.entry(e, attrs))
                    self.send(mid, ldap_result(0x65, 0))
                elif op_t == 0x77 and not isinstance(self.request, ssl.SSLSocket) and self.server.starttls:  # StartTLS
                    oid = next((v for t, v in items(op_v) if t == 0x80), b"").decode()
                    if oid != "1.3.6.1.4.1.1466.20037":
                        self.send(mid, tlv(0x78, enc_int(2, 0x0A) + tlv(0x04) + tlv(0x04, b"unbekannte Erweiterung")))
                        continue
                    LOG.append(("starttls",))
                    self.send(mid, tlv(0x78, enc_int(0, 0x0A) + tlv(0x04) + tlv(0x04) + tlv(0x8A, oid.encode())))
                    self.request = self.server.ctx.wrap_socket(self.request, server_side=True)
                elif op_t == 0x42:  # Unbind
                    return
                else:
                    self.send(mid, ldap_result(0x65, 2, "nicht unterstützt"))
        except (ConnectionError, ssl.SSLError, OSError, IndexError):
            return

    @staticmethod
    def find_user(name):
        for e in ENTRIES.values():
            if "userprincipalname" in e and (e["_dn"].lower() == name.lower() or
                                             e["userprincipalname"][0].lower() == name.lower()):
                return e
        return None

    @staticmethod
    def entry(e, attrs):
        out = b""
        want = [a for a in attrs if a != "*"]
        for a in (want or [k for k in e if not k.startswith("_")]):
            vals = e.get(a.lower())
            if not vals:
                continue
            out += tlv(0x30, tlv(0x04, a.encode()) + tlv(0x31, b"".join(tlv(0x04, b(v)) for v in vals)))
        return tlv(0x64, tlv(0x04, e["_dn"].encode()) + tlv(0x30, out))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, ctx, starttls=False):
        super().__init__(addr, Handler)
        self.ctx = ctx
        self.starttls = starttls      # Klartext-Port, der StartTLS anbietet (statt sofort TLS zu sprechen)

    def get_request(self):
        sock, addr = super().get_request()
        if self.starttls:
            return sock, addr
        try:
            return self.ctx.wrap_socket(sock, server_side=True), addr
        except ssl.SSLError:
            sock.close()
            raise OSError("tls")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=636)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--starttls-port", type=int, default=0)
    ap.add_argument("--dir", default="/tmp/ldapmock")
    a = ap.parse_args()
    os.makedirs(a.dir, exist_ok=True)
    cert, key = os.path.join(a.dir, "dc.pem"), os.path.join(a.dir, "dc.key")
    if not os.path.exists(cert):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "30", "-subj", "/CN=dc01.firma.example",
                        "-addext", "subjectAltName=DNS:dc01.firma.example,IP:127.0.0.1"],
                       check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv = Server((a.host, a.port), ctx)
    if a.starttls_port:
        st = Server((a.host, a.starttls_port), ctx, starttls=True)
        threading.Thread(target=st.serve_forever, daemon=True).start()
        print(f"mock-ldap lauscht auf ldap://{a.host}:{a.starttls_port} (StartTLS)", flush=True)
    print(f"mock-ldap lauscht auf ldaps://{a.host}:{a.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
