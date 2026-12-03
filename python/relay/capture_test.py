#!/usr/bin/env python3
"""Round-5 acceptance test (section 2.4): does a candidate outer key/fb0
decode all 36 real KX m1 captures?

Standard library only.  The cipher model is NOT invented here: it is the
round-4 PROVEN-EMU model quoted in section 1 of OPENCODE_PROMPT_ROUND5.md.

Usage:
  python3 capture_test.py --key <hex> --fb0 <hex>
  python3 capture_test.py --key a977d392db0e55b99d1641c2d4f82739 --fb0 ea
"""
import argparse
import sys

CAPTURES = {
    "A": "CA8215F4722ED5 E4C255B4326E95 C78413F27428D3 C18017F6702CD7 E3CC5BBA3C609B "
         "DC8215F4722ED5 EEC255B4326E95 E8C255B4326E95 F9C057B6306C97 DA8215F4722ED5",
    "B": "FB2869DB0721AB E53475C71B3DB7 C03E7FCD1137BD E23E7FCD1137BD CC3677C5193FB5 "
         "CE3677C5193FB5 FF2869DB0721AB D82E6FDD0127AD E92C6DDF0325AF FB2869DB0721AB",
    "C": "EBE75A4DCF4BD1 E6FF4255D753C9 C0E75A4DCF4BD1 E2E75A4DCF4BD1 ECEF5245C743D9 "
         "DDEF5245C743D9 EFEF5245C743D9 C8E75A4DCF4BD1 EAE75A4DCF4BD1 DBE75A4DCF4BD1",
    "D": "C43A912A5A586D C63A912A5A586D E03A912A5A586D E23A912A5A586D CC2A813A4A487D "
         "DE2A813A4A487D",
}

# Section 1.3a: exchanger key built by 0x420BF6B from 0x227BBB0.
DEFAULT_KX_KEY = bytes.fromhex("a977d392db0e55b99d1641c2d4f82739")


class Arc4:
    def __init__(self, key):
        S = list(range(256)); j = 0; n = len(key)
        for i in range(256):
            j = (j + S[i] + key[i % n]) & 0xFF
            S[i], S[j] = S[j], S[i]
        self.S = S; self.i = 0; self.j = 0

    def byte(self):
        self.i = (self.i + 1) & 0xFF
        self.j = (self.j + self.S[self.i]) & 0xFF
        S = self.S
        S[self.i], S[self.j] = S[self.j], S[self.i]
        return S[(S[self.i] + S[self.j]) & 0xFF]

    def crypt(self, data):
        return bytes(b ^ self.byte() for b in data)


def ks(key, n):
    c = Arc4(key)
    return bytes(c.byte() for _ in range(n))


def feedback_decrypt(ct, key, fb0):
    """Section 1.1: pt[i] = ct[i] ^ ks[i] ^ fb, fb = ct[i] (input byte)."""
    k = ks(key, len(ct))
    out = bytearray(); fb = fb0
    for i, b in enumerate(ct):
        out.append(b ^ k[i] ^ fb)
        fb = b
    return bytes(out)


def checksum(data):
    s = 0
    for i in range(0, len(data) - 1, 2):
        s += (data[i] << 8) | data[i + 1]
    if len(data) & 1:
        s += data[-1] << 8
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def unshift_left(y, a):
    x = y
    sh = a
    while sh < 32:
        x ^= (y << sh) & 0xFFFFFFFF
        sh += a
    return x & 0xFFFFFFFF


def unshift_right(y, a):
    x = y
    sh = a
    while sh < 32:
        x ^= y >> sh
        sh += a
    return x & 0xFFFFFFFF


def inv_xorshift32(x):
    x = unshift_left(x, 5)     # undo x ^= x<<5
    x = unshift_right(x, 7)    # undo x ^= x>>7
    x = unshift_left(x, 13)    # undo x ^= x<<13
    return x & 0xFFFFFFFF


def ntohl(b):
    return int.from_bytes(b, "big")


def packets(text):
    return [bytes.fromhex(x) for x in text.split()]


def run(key, fb0, flag, kx_key, verbose=True):
    results = [True] * 5
    names = ["decrypt", "checksum 36/36", "flag bits", "payload stable/differs", "inner nonce"]
    all_pt = {}
    all_payload = {}

    # step 1: decrypt is total; we only need to compute it.
    for name, text in CAPTURES.items():
        ps = packets(text)
        all_pt[name] = [feedback_decrypt(p, key, fb0) for p in ps]
        all_payload[name] = [pt[3:7] for pt in all_pt[name]]

    # step 2: checksum must be valid for all 36
    bad = []
    for name, text in CAPTURES.items():
        for p, pt in zip(packets(text), all_pt[name]):
            want = (pt[1] << 8) | pt[2]
            if checksum(bytes([pt[0]]) + pt[3:7]) != want:
                bad.append((name, p.hex(), hex(want)))
    results[1] = not bad

    # step 3: pt0 top bits
    flags = {pt[0] & 0xC0 for pts in all_pt.values() for pt in pts}
    results[2] = (flags == {flag})

    # step 4: payload constant within attempt, different across attempts
    stable = all(len(set(v)) == 1 for v in all_payload.values())
    vals = [v[0] for v in all_payload.values()]
    differs = len(set(vals)) == len(vals)
    results[3] = stable and differs

    # step 5: inner RC4 and xorshift inversion
    tvals = {}
    step5 = True
    for name in CAPTURES:
        payload = all_payload[name][0]
        inner = Arc4(kx_key).crypt(payload)
        w = inv_xorshift32(ntohl(inner))
        if w % 8:
            step5 = False
            tvals[name] = "w=%08X (not divisible by 8)" % w
        else:
            inv125 = pow(125, -1, 1 << 29)
            t = ((w // 8) * inv125) & ((1 << 29) - 1)
            tvals[name] = t
    results[4] = step5

    if verbose:
        print("outer key = %s   fb0 = %02X   expected flag = %02X" % (key.hex(), fb0, flag))
        for i, (ok, nm) in enumerate(zip(results, names), 1):
            print("  step %d %-24s %s" % (i, nm, "PASS" if ok else "FAIL"))
        if bad:
            for name, h, w in bad[:5]:
                print("    bad checksum %s pt=%s want=%s" % (name, h, w))
            if len(bad) > 5:
                print("    ... and %d more" % (len(bad) - 5))
        print("  pt0 flags observed:", sorted(hex(x) for x in flags))
        print("  payloads per attempt:")
        for name in CAPTURES:
            print("    %s %s  tA mod 2^29 = %s"
                  % (name, all_payload[name][0].hex(), tvals[name]))
    ok = all(results)
    print("CAPTURE-TEST:", "PASS" if ok else "FAIL")
    return ok, results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", required=True)
    ap.add_argument("--fb0", default="ea")
    ap.add_argument("--flag", default="80")
    ap.add_argument("--kx-key", default=DEFAULT_KX_KEY.hex())
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    key = bytes.fromhex(args.key.replace(" ", ""))
    fb0 = int(args.fb0, 16) & 0xFF
    flag = int(args.flag, 16) & 0xFF
    kx = bytes.fromhex(args.kx_key.replace(" ", ""))
    ok, _ = run(key, fb0, flag, kx, verbose=not args.quiet)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
