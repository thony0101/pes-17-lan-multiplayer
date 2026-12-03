#!/usr/bin/env python3
"""Differential test: Python relay (oracle, relay/kps_relay.py) vs Rust kps_relay.

Simulated clients drive a scripted session (KX, SYN, OPENs, session, every routing path,
acks, resends with backoff, keep-alives, idle drop, re-KX, stats).  Every event goes to the
Python Relay; the same event list is replayed by `kps_relay --replay-events`.  Per event, the
decrypted+decoded plaintext of every outgoing datagram and every log line must be equal.
(Wire bytes may differ only in the zlib encoder, so we compare after decoding.)

usage: python3 tests/diff_relay.py path/to/kps_relay
"""
import os
import random
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
RELAY_DIR = os.path.join(HERE, "..", "python", "relay")
sys.path.insert(0, RELAY_DIR)
import kps_relay as R      # noqa: E402
import kps_lltcp as LL     # noqa: E402
import kps_secure as ks    # noqa: E402
import kps_keys as kk      # noqa: E402

OUTER = R.proven_outer_key()
FB0 = 0xEA


def addr_str(a):
    return "%s:%d" % a


class Client:
    def __init__(self, ip, port, t):
        self.addr = (ip, port)
        self.t = t
        self.seq = 0
        self.out_seq = {}
        self.rx = {}
        self.key = None

    def kx(self):
        return R.kx_wrap(kk.active_share(self.t), flag=1, clock=self.t, outer_key=OUTER, fb0=FB0)

    def rec(self, kind, msgs=(), rid=None, body_b=None, seq=None):
        if rid is None:
            rid = self.rx.get(kind, -1) + 1
        body = b""
        rf = 0
        if msgs:
            s = self.out_seq.get(kind, 0) if seq is None else seq
            blob = b"".join(bytes([len(m)]) + m for m in msgs)
            body = bytes([0]) + struct.pack(">IH", s, len(blob) - 1) + blob
            if seq is None:
                self.out_seq[kind] = s + len(msgs)
            rf |= 2
        if body_b is not None:
            body += body_b
            rf |= 1
        rt = 5 if msgs else kind
        return bytes([(kind & 0xF) << 4, (rt << 4) | rf]) + struct.pack(">I", rid) + body

    def dgram(self, *records):
        self.seq += 1
        plain = LL.l1_build(self.seq, 0x80, b"".join(records))
        return ks.cbc_rc4_encrypt(ks.py_frame(0, self.t, plain), self.key, FB0)

    def take(self, plain):
        h = LL.l1_parse(plain)
        for kind, low, rt, rf, rid, body in LL.l2_parse(h["payload"]):
            if rf & 2 and body:
                seqs, _ = LL.body_a_parse(body)
                if seqs:
                    self.rx[kind] = max(self.rx.get(kind, -1), max(seqs))
        LL.LAST_BODY_B.clear()


def decode_out(wire, key):
    if key is None:
        return None
    try:
        pl = ks.py_decode(ks.cbc_rc4_decrypt(wire, key, FB0))
        if pl is not None:
            return "S:" + pl.hex()
    except Exception:
        pass
    try:
        inner, _ = R.kx_unwrap(wire, OUTER, FB0)
        return "KX:" + inner.hex()
    except Exception:
        return "UNDECODABLE:" + wire.hex()


def main(rust_bin):
    logs = []
    relay = R.Relay(log=logs.append, outer_key=OUTER, fb0=FB0)
    events = []          # (line, expected [(addr, plain)], expected logs)
    clients = {}
    rnd = random.Random(7)

    def run(line_kind, now, addr=None, wire=b""):
        if line_kind == "IN":
            outs = relay.handle(addr, wire, now_ms=now)
            line = "IN %s %d %s" % (addr_str(addr), now, wire.hex())
        else:
            outs = relay.tick(now_ms=now)
            line = "TICK %d" % now
        exp = []
        for dest, w in outs:
            p = relay.peers.get(dest)
            key = p.key if p is not None else None
            exp.append((addr_str(dest), decode_out(w, key), key))
            c = clients.get(dest)
            if c is not None and p is not None and p.ready:
                c.key = p.key
                d = exp[-1][1]
                if d and d.startswith("S:"):
                    c.take(bytes.fromhex(d[2:]))
        events.append((line, exp, list(logs)))
        logs.clear()

    def send(c, now, *recs):
        run("IN", now, c.addr, c.dgram(*recs))

    def ticks(t0, t1, step=10):
        t = t0
        while t <= t1:
            run("TICK", t)
            t += step
        return t1

    A = clients[("10.0.0.1", 5730)] = Client("10.0.0.1", 5730, 0x100000)
    B = clients[("10.0.0.2", 5731)] = Client("10.0.0.2", 5731, 0x234567)
    C = clients[("10.0.0.3", 5732)] = Client("10.0.0.3", 5732, 0x345678)
    t = 0
    run("IN", t, A.addr, A.kx())
    run("IN", t, B.addr, B.kx())
    run("IN", t, ("10.0.0.9", 1), b"\x01\x02\x03\x04\x05")       # junk
    for c in (A, B):
        c.key = relay.peers[c.addr].key
    t = 10
    for c in (A, B):
        send(c, t, c.rec(0, [b"\x80"]))
    t = 20
    for c in (A, B):
        send(c, t, c.rec(1, [b"\x80\x05"]))
    ticks(21, 60)
    t = 61
    for c in (A, B):
        send(c, t, c.rec(1), c.rec(5))             # ack key1, first record on key 5
    ticks(62, 100)
    t = 101
    for c in (A, B):
        send(c, t, c.rec(5), c.rec(1, [bytes([0x80, k]) for k in (9, 10, 11, 12, 13, 14, 15, 6, 7)]))
    ticks(102, 140)
    t = 141
    for c in (A, B):
        send(c, t, c.rec(1), *[c.rec(k) for k in (9, 10, 11, 12, 13, 14, 15, 6, 7)])
    ticks(142, 200)
    bid = relay.peers[B.addr].member_id
    aid = relay.peers[A.addr].member_id
    t = 201
    send(A, t, c.rec(9) if False else A.rec(9, [b"\x11\x22\x33"]))
    send(B, t, B.rec(9, [b"\x44", b"\x55\x66"]))
    send(A, t + 1, A.rec(10, [struct.pack("<I", 10) + b"\x01\x02", b"\x03\x04\x05\x06"]))
    send(A, t + 2, A.rec(14, [bytes([0x80 | bid << 1, 0x00]) + b"to B"]))
    send(A, t + 3, A.rec(14, [bytes([0x80 | 7 << 1, 0x00]) + b"to 7"]))
    send(A, t + 4, A.rec(14, [b"\x40\x10bad"]))
    send(B, t + 5, B.rec(15, [b"plain from B", b"\x84\x00looks like hdr"]))
    send(A, t + 6, A.rec(11, [b"server only"]), A.rec(12, [b"k12"]), A.rec(13, [b"k13 raw"]))
    send(A, t + 7, A.rec(6, [bytes([0x80 | bid << 1, 0x00]) + b"k6 addressed"]))
    send(A, t + 8, A.rec(7, [b"\x01k7 plain"]))
    send(A, t + 9, A.rec(3, [b"low kind"]))
    send(B, t + 10, B.rec(15, [b"with body B"], body_b=bytes([0x80, 0, 0, 2]) + b"xyz"))
    send(B, t + 11, B.rec(15, [b"dup"], seq=0))                          # duplicate -> no new data
    send(A, t + 12, A.rec(0, [b"\x08"]))                                  # keepalive request
    send(A, t + 13, A.rec(1, [b"\x40\x06"]))                              # CLOSE 6
    t = ticks(t + 14, 600)
    # A acks everything (RTT samples); B stays silent -> resends with backoff
    for k in list(A.rx):
        pass
    send(A, 601, *[A.rec(k) for k in sorted(A.rx)])
    t = ticks(602, 6000, 10)
    send(A, 6001, A.rec(0, [b"\x04"]), *[A.rec(k) for k in sorted(A.rx)])
    t = ticks(6002, 12000, 10)          # B idle > 10 s -> dropped, A gets a new session list
    send(A, 12001, *[A.rec(k) for k in sorted(A.rx)])
    # C joins late, then A restarts (fresh KX from the same address)
    run("IN", 12002, C.addr, C.kx())
    C.key = relay.peers[C.addr].key
    send(C, 12003, C.rec(0, [b"\x80"]))
    A2 = Client("10.0.0.1", 5730, 0x0ABCDE)
    clients[A.addr] = A2
    run("IN", 12004, A2.addr, A2.kx())
    A2.key = relay.peers[A2.addr].key
    send(A2, 12005, A2.rec(0, [b"\x80"]))
    for t0 in range(12006, 30500, 2000):        # A2 stays alive (acks), C goes idle
        ticks(t0, t0 + 1950, 50)
        send(A2, t0 + 1999, *[A2.rec(k) for k in sorted(A2.rx)] or [A2.rec(0)])
    # random fuzz: corrupted datagrams from a known peer
    for i in range(20):
        w = bytearray(A2.dgram(A2.rec(0)))
        w[rnd.randrange(len(w))] ^= 1 << rnd.randrange(8)
        run("IN", 30600 + i, A2.addr, bytes(w))

    with tempfile.NamedTemporaryFile("w", suffix=".events", delete=False) as f:
        for line, _, _ in events:
            f.write(line + "\n")
        path = f.name
    res = subprocess.run([rust_bin, "--replay-events", path], capture_output=True, text=True, timeout=120)
    got = []
    cur = None
    for line in res.stdout.splitlines():
        if line.startswith("EV "):
            cur = {"out": [], "log": []}
            got.append(cur)
        elif line.startswith("OUT "):
            _, a, h = line.split(" ", 2)
            cur["out"].append((a, bytes.fromhex(h)))
        elif line.startswith("LOG "):
            cur["log"].append(line[4:])
    bad = 0
    nout = sum(len(e[1]) for e in events)
    if len(got) != len(events):
        print("event count differs: python %d rust %d" % (len(events), len(got)))
        print(res.stderr[-2000:])
        bad += 1
    for i, ((line, exp, elogs), g) in enumerate(zip(events, got)):
        gdec = [(a, decode_out(w, key)) for (a, w), (_, _, key) in zip(g["out"], exp)] if len(g["out"]) == len(exp) else None
        edec = [(a, d) for a, d, _ in exp]
        if gdec != edec or g["log"] != elogs:
            bad += 1
            if bad <= 5:
                print("MISMATCH at event %d: %s" % (i, line[:80]))
                print("  py  out:", edec[:4])
                print("  rs  out:", [(a, decode_out(w, None)) for a, w in g["out"]][:4] if gdec is None else gdec[:4])
                print("  py  log:", elogs[:6])
                print("  rs  log:", g["log"][:6])
    print("DIFF-RELAY: %s (%d events, %d datagrams, %d mismatches)" % ("PASS" if not bad else "FAIL", len(events), nout, bad))
    os.unlink(path)
    return bad == 0


if __name__ == "__main__":
    sys.exit(0 if main(sys.argv[1]) else 1)
