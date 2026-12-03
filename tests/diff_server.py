#!/usr/bin/env python3
"""Differential test: Python pes17_gate_server.py vs Rust pes17_server.

Replays the REAL client requests recorded in server logs (every "conn#N REQUEST" line,
on the same GATE/ACCOUNT/MENU port and from one 127.0.0.x address per real client IP)
against both servers, and compares every reply and every server push (decoded, with
time/port fields normalized).  Also compares HTTP and STUN answers.

usage: python3 tests/diff_server.py RUST_SERVER_BIN LOG [LOG...]
"""
import ast
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
GAME = os.path.abspath(os.path.join(HERE, "..", "python"))
sys.path.insert(0, GAME)
import ncl_proto as N  # noqa: E402

PORTS = {"py": dict(http=8180, gate=10100, account=10101, menu=10102, stun=3578, relay=10110),
         "rs": dict(http=8280, gate=10200, account=10201, menu=10202, stun=3678, relay=10210)}


def lan_ini(p):
    return ("[lan]\nhost = 127.0.0.1\nport = %(http)d\ngate_port = %(gate)d\naccount_port = %(account)d\n"
            "menu_port = %(menu)d\nstun_port = %(stun)d\nrelay_port = %(relay)d\nrelay_mode = external\n"
            "verbose = 0\nsvrlist_types = GATE,ACCOUNT,MENU\n" % p)


def start(kind, rust_bin, base):
    with open(os.path.join(base, "lan.ini"), "w") as f:
        f.write(lan_ini(PORTS[kind]))
    if kind == "py":
        env = dict(os.environ, PES17_BASE=base)
        p = subprocess.Popen([sys.executable, "-u", os.path.join(GAME, "pes17_gate_server.py")],
                             cwd=base, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    else:
        p = subprocess.Popen([rust_bin, "--base", base, "--quiet"], stdout=subprocess.DEVNULL,
                             stderr=subprocess.STDOUT)
    port = PORTS[kind]["gate"]
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return p
        except OSError:
            time.sleep(0.1)
    raise SystemExit("%s server did not start" % kind)


def parse_log(path):
    """[(conn, label, ip, cmd, seq, req)] in log order."""
    conns = {}
    out = []
    pend = {}
    rx_from = re.compile(r"\[NCL\] (GATE|ACCOUNT|MENU) conn#(\d+) from ([\d.]+):\d+")
    rx_hdr = re.compile(r"\[NCL\] conn#(\d+) << cmd=0x([0-9a-f]+) \(.*?\) len=\d+ seq=(\d+)")
    rx_req = re.compile(r"\[NCL\] conn#(\d+) REQUEST \[(\w+)\] (\{.*\})\s*$")
    with open(path, encoding="utf-8", errors="surrogateescape") as f:
        for line in f:
            m = rx_from.search(line)
            if m:
                conns[int(m.group(2))] = (m.group(1), m.group(3))
                continue
            m = rx_hdr.search(line)
            if m:
                pend[int(m.group(1))] = (int(m.group(2), 16), int(m.group(3)))
                continue
            m = rx_req.search(line)
            if m:
                n = int(m.group(1))
                if n not in conns or n not in pend:
                    continue
                try:
                    req = ast.literal_eval(m.group(3))
                except Exception:
                    continue
                cmd, seq = pend.pop(n)
                out.append((n, conns[n][0], conns[n][1], cmd, seq, req, m.group(2)))
    return out


class Client:
    def __init__(self, kind, label, src_ip):
        self.sock = socket.socket()
        self.sock.bind((src_ip, 0))
        self.sock.connect(("127.0.0.1", PORTS[kind][label.lower()]))
        self.sock.setblocking(False)
        self.buf = b""

    def send(self, cmd, seq, req, enc):
        self.sock.sendall(N.frame_encode(cmd, seq, N.payload_encode(req, encrypt=(enc == "blowfish"))))

    def frames(self, wait):
        """all complete frames that arrive within `wait` seconds of quiet"""
        out = []
        end = time.time() + wait
        while True:
            r, _, _ = select.select([self.sock], [], [], max(0, end - time.time()))
            if not r:
                break
            try:
                d = self.sock.recv(65536)
            except BlockingIOError:
                continue
            if not d:
                break
            self.buf += d
            end = time.time() + 0.03
        while True:
            ln = N.peek_length(self.buf)
            if ln is None or len(self.buf) < 24 + ln:
                break
            fr, self.buf = self.buf[:24 + ln], self.buf[24 + ln:]
            f = N.frame_decode(fr)
            try:
                obj = N.payload_decode(f["payload"])[0]
            except Exception:
                obj = N.unpackb(f["payload"], 9)[0]
            out.append((f["cmd"], f["seq"], norm(obj)))
        return out


def norm(o, key=None):
    if isinstance(o, dict):
        return {k: norm(v, k) for k, v in o.items()}
    if isinstance(o, list):
        return [norm(x, key) for x in o]
    if isinstance(o, (bytes, bytearray)):
        try:
            obj, end = N.unpackb(bytes(o))
            if end == len(o) and isinstance(obj, (dict, list)):
                return ("BLOB", norm(obj, key))
        except Exception:
            pass
        return bytes(o)
    if key in ("date",) and isinstance(o, int):
        return "TIME"
    if key in ("svrport", "port") and isinstance(o, int):
        return "PORT"
    if isinstance(o, str):
        o = re.sub(r"127\.0\.0\.1:(8180|8280)", "127.0.0.1:HTTP", o)
    return o


def run_log(rust_bin, path):
    reqs = parse_log(path)
    if not reqs:
        return 0, 0
    ipmap = {}
    srvs, bases = {}, {}
    for k in ("py", "rs"):
        bases[k] = tempfile.mkdtemp(prefix="diffsrv_%s_" % k)
        srvs[k] = start(k, rust_bin, bases[k])
    clients = {"py": {}, "rs": {}}
    bad = 0
    try:
        for (n, label, ip, cmd, seq, req, enc) in reqs:
            src = ipmap.setdefault(ip, "127.0.0.%d" % (len(ipmap) + 2))
            got = {}
            for k in ("py", "rs"):
                if n not in clients[k]:
                    clients[k][n] = Client(k, label, src)
                clients[k][n].send(cmd, seq, req, enc)
            for k in ("py", "rs"):
                got[k] = {c: cl.frames(0.12 if c == n else 0.02) for c, cl in clients[k].items()}
            for c in got["py"]:
                a, b = got["py"][c], got["rs"].get(c, [])
                if sorted(map(repr, a)) != sorted(map(repr, b)):
                    bad += 1
                    if bad <= 6:
                        print("MISMATCH %s conn#%d after %s -> conn#%d" % (os.path.basename(path), n, req.get("msgid"), c))
                        print("   py:", repr(a)[:900])
                        print("   rs:", repr(b)[:900])
            if req.get("msgid") == "CMD_DISCONNECT":
                pass
        # HTTP + STUN spot checks
        for path_, body in (("/u/9", b""), ("/u/8", b"konami_id=abc&passwd=x&type=0"),
                            ("/u/54", b"msgid=CMD_AUTH_STEAM&rqid=7&ticket=1"), ("/gi.php", b""),
                            ("/x/info/a.txt", b""), ("/save.php", b""), ("/other", b"")):
            res = {}
            for k in ("py", "rs"):
                s = socket.create_connection(("127.0.0.1", PORTS[k]["http"]))
                s.sendall(b"POST %s HTTP/1.1\r\nContent-Length: %d\r\n\r\n%s" % (path_.encode(), len(body), body))
                data = b""
                while True:
                    d = s.recv(65536)
                    if not d:
                        break
                    data += d
                hdr, _, bd = data.partition(b"\r\n\r\n")
                try:
                    import json
                    bd = json.loads(bd)
                    if isinstance(bd, dict) and "data" in bd:
                        bd["data"].get("gate", [{}])[0].pop("ip", None)
                        bd["data"].get("stun", [{}])[0].pop("ip", None)
                except Exception:
                    pass
                res[k] = (hdr.split(b"\r\n")[0], bd)
            if res["py"] != res["rs"]:
                bad += 1
                print("HTTP MISMATCH %s\n   py: %r\n   rs: %r" % (path_, res["py"], res["rs"]))
        stun_req = (struct.pack(">HHI", 1, 24, 0x2112A442) + b"T" * 12 +
                    struct.pack(">HH", 0x9090, 6) + b"abcdef\0\0" + struct.pack(">HH", 0x0026, 8) + b"\0" * 8)
        res = {}
        for k in ("py", "rs"):
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            u.bind(("127.0.0.1", 47555))
            u.settimeout(2)
            u.sendto(stun_req, ("127.0.0.1", PORTS[k]["stun"]))
            r = u.recv(2048)
            res[k] = r.replace(struct.pack(">H", PORTS[k]["stun"]), b"PP")
            u.close()
        if res["py"] != res["rs"]:
            bad += 1
            print("STUN MISMATCH\n   py: %s\n   rs: %s" % (res["py"].hex(), res["rs"].hex()))
    finally:
        for p in srvs.values():
            p.terminate()
            p.wait()
        for b in bases.values():
            shutil.rmtree(b, ignore_errors=True)
    return len(reqs), bad


def main():
    rust_bin = sys.argv[1]
    total = bad = 0
    for log in sys.argv[2:]:
        n, b = run_log(rust_bin, log)
        print("  %-28s %4d requests, %d mismatches" % (os.path.basename(log), n, b), flush=True)
        total += n
        bad += b
    print("DIFF-SERVER: %s (%d requests, %d mismatches)" % ("PASS" if not bad else "FAIL", total, bad))
    return bad == 0


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
