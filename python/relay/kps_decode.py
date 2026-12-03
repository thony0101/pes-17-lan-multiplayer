#!/usr/bin/env python3
"""kps_decode — decode one KPS lltcp plaintext datagram (after the Secure layer).
Standard library only.  decode(plaintext) -> dict.

Layer 1 (0x41F46C8):  seq u32 BE | flags u8 (0x80 reliable-ack-request, 0x40 ext)
                      [ext u32 BE = peer's last L1 seq, ext u8] | payload
Layer 2 (list until end):  [kind<<4 | low] [rectype<<4 | recflags&3] [id u32 BE] [body]
   id = cumulative ack of the other side's data on this kind (next expected data seq)
   recflags 2 = body A: [count-1] then per element: seq u32 BE, u16 BE (blob len-1), blob
                blob = one or more [u8 len][msg]
   recflags 0 = pure ack (no body);  recflags 1 = body B (rest of datagram, not seen in use)
Kind 0  : connection control flag byte  (0x80 SYN, 0x90 SYN-ACK, 0x10 ACK, 0x08 keep-alive
          request, 0x04 keep-alive response, 0x40 close)
Kind 1  : channel management [flags][key]  (0x80 OPEN, 0x90 OPEN-ACK, 0x40 CLOSE, 0x20 RESET)
Kind 5  : session membership, one byte per element: bit7 not-self, bit6 relay/host, low5 id
Kind 6+ : game data; mode-1 header u16 BE: 0x8000|to<<9 (to), 0x4000|from<<4 (from)
"""
import struct
import sys

K0 = {0x80: "SYN", 0x90: "SYN-ACK", 0x10: "ACK", 0x08: "KEEPALIVE-REQ", 0x04: "KEEPALIVE-RSP",
      0x40: "CLOSE"}
K1 = {0x80: "OPEN", 0x90: "OPEN-ACK", 0x40: "CLOSE", 0x20: "RESET"}


def _msgs(blob):
    out, q = [], 0
    while q < len(blob):
        n = blob[q]
        if n == 0 or q + 1 + n > len(blob):
            return None
        out.append(blob[q + 1:q + 1 + n]); q += 1 + n
    return out


def _body_a(payload, p):
    """-> (elements, new_p) or (None, p) if malformed."""
    if p >= len(payload):
        return None, p
    count = payload[p] + 1; q = p + 1; els = []
    for _ in range(count):
        if len(payload) - q < 6:
            return None, p
        seq, bl = struct.unpack_from(">IH", payload, q); bl += 1; q += 6
        if len(payload) - q < bl:
            return None, p
        msgs = _msgs(payload[q:q + bl]); q += bl
        if msgs is None:
            return None, p
        els.append({"seq": seq, "msgs": msgs})
    return els, q


def explain(kind, msg):
    if kind == 0 and len(msg) == 1:
        return K0.get(msg[0], "flags %02X" % msg[0])
    if kind == 1 and len(msg) == 2:
        return "%s key %d" % (K1.get(msg[0], "flags %02X" % msg[0]), msg[1])
    if kind == 5:
        parts = []
        for b in msg:
            role = "relay" if b & 0xC0 == 0xC0 else ("member" if b & 0x80 else "own")
            parts.append("%s=%d" % (role, b & 0x1F))
        return "session " + " ".join(parts)
    if kind > 5 and len(msg) >= 2:
        h = (msg[0] << 8) | msg[1]
        if h & 0xC000 and not h & 0x000F and not (h & 0x8000 and h & 0x4000):
            to = (h >> 9) & 0x1F if h & 0x8000 else None
            frm = (h >> 4) & 0x1F if h & 0x4000 else None
            return "game %s%s %d B" % ("to=%d " % to if to is not None else "",
                                       "from=%d" % frm if frm is not None else "", len(msg) - 2)
    return "data %d B" % len(msg)


def decode(plain):
    r = {"ok": False, "len": len(plain)}
    if len(plain) < 5:
        r["error"] = "short L1"; return r
    seq, flags = struct.unpack_from(">IB", plain, 0); p = 5
    r.update(seq=seq, flags=flags, reliable=bool(flags & 0x80))
    if flags & 0x40:
        if len(plain) < 10:
            r["error"] = "short ext"; return r
        r["ext"] = struct.unpack_from(">I", plain, 5)[0]; r["ext_byte"] = plain[9]; p = 10
    recs = []
    while p < len(plain):
        if len(plain) - p < 6:
            r["error"] = "trailing %d bytes" % (len(plain) - p); break
        k = plain[p]; rb = plain[p + 1]; rid = struct.unpack_from(">I", plain, p + 2)[0]
        rec = {"kind": k >> 4, "low": k & 0xF, "rectype": rb >> 4, "recflags": rb & 3, "id": rid}
        p += 6
        if rb & 2:
            els, q = _body_a(plain, p)
            if els is None:
                r["error"] = "bad body A"; recs.append(rec); break
            rec["elements"] = [{"seq": e["seq"], "msgs": [m.hex() for m in e["msgs"]],
                                "what": [explain(rec["kind"], m) for m in e["msgs"]]} for e in els]
            p = q
        if rb & 1:
            import kps_lltcp as _LL
            n = _LL.body_b_len(plain, p)
            if n is None:
                r["error"] = "bad body B"; recs.append(rec); break
            rec["body_b"] = plain[p:p + n].hex(); p += n
        recs.append(rec)
    r["records"] = recs
    r["ok"] = "error" not in r
    return r


def fmt(r):
    if not r.get("seq") and not r.get("records"):
        return "undecodable: %s" % r.get("error")
    s = "L1 seq=%d flags=%02X" % (r["seq"], r["flags"])
    if "ext" in r:
        s += " ext=%d/%02X" % (r["ext"], r["ext_byte"])
    for x in r.get("records", []):
        s += " | k%d id=%d" % (x["kind"], x["id"])
        if "elements" in x:
            s += " " + "; ".join("#%d %s" % (e["seq"], ",".join(e["what"])) for e in x["elements"])
        elif x["recflags"] == 0:
            s += " ack"
        if "body_b" in x:
            s += " B[%s]" % x["body_b"]
    if r.get("error"):
        s += " !! " + r["error"]
    return s


# Real datagrams from the emulated game (PROGRESS.md T3k/T3r/T4/T7) with expected meaning.
SAMPLES = [
    ("00000004805052000000000000000000000303414243",
     "L1 seq=4 flags=80 | k5 id=0 #0 session own=1 own=2 own=3"),   # T3k test bytes "ABC" on key 5
    ("0000004b400000000764000200000002000000000200010104101000000001505000000001",
     "L1 seq=75 flags=40 ext=7/64 | k0 id=2 #2 KEEPALIVE-RSP | k1 id=1 ack | k5 id=1 ack"),
    ("0000000880000000000003", "L1 seq=8 flags=80 | k0 id=3 ack"),
    ("0000000780005200000002000000000100010108", "L1 seq=7 flags=80 | k0 id=2 #1 KEEPALIVE-REQ"),
    ("00000004805052000000000000000000000202c102",
     "L1 seq=4 flags=80 | k5 id=0 #0 session relay=1 own=2"),
    ("0000000a40000000052300000000000110120000000200000000010005028006022006505000000001",
     "L1 seq=10 flags=40 ext=5/23 | k0 id=1 ack | k1 id=2 #1 OPEN key 6,RESET key 6 | k5 id=1 ack"),
]


def selftest():
    ok = True
    for h, want in SAMPLES:
        got = fmt(decode(bytes.fromhex(h)))
        good = got == want
        ok &= good
        print("%s %s\n     -> %s" % ("OK " if good else "BAD", h, got))
        if not good:
            print("     want %s" % want)
    # member header round trip
    for msg, want in ((bytes.fromhex("8400") + b"hi", "game to=2  2 B"), (bytes.fromhex("4010") + b"hi", "game from=1 2 B")):
        got = explain(6, msg); good = got == want; ok &= good
        print("%s header %s -> %s" % ("OK " if good else "BAD", msg[:2].hex(), got))
    print("KPS-DECODE-SELFTEST: %s" % ("PASS" if ok else "FAIL"))
    return ok


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        sys.exit(0 if selftest() else 1)
    for line in (sys.argv[1:] or sys.stdin):
        line = line.strip()
        if line:
            print(fmt(decode(bytes.fromhex(line.replace(" ", "")))))
