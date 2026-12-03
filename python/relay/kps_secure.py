#!/usr/bin/env python3
"""T4 Python translation of (a) the game's CBC-RC4 primitive 0x4204934 and
(b) the real frame builder 0x420ACA2 / frame decoder 0x420B13C.

These are the SECOND check (rule 0.1 point 4): emu_secure.py runs the game's
own bytes in Unicorn and prints them; this module only reproduces them.

Frame format (proven byte-for-byte against 0x420ACA2 for every size):
  byte0 = ((xorshift32(timeGetTime*1000) >> ... ) & 0x3F) | (flag?0x80:0) & 0xBF
  body  = htons(ones_complement_checksum(byte0 + payload)) | payload
  if zlib.compress(body, 9) fits in len(body) bytes:
      frame = (byte0 | 0x40) | zlib(body, 9)      ; compressed
  else:
      frame = byte0 | body                        ; uncompressed

The xorshift uses shifts 13 / 7 / 5 (dis/0420ACA2.txt 0420AD3B..0420AD58:
`shl ecx,0xd / xor / shr edx,7 / xor / shl eax,5 / xor`).  The `shr 7` was
previously mistranslated as `>>17`; that only matched for clocks whose low six
bits happened to be zero.
"""
import struct
import zlib
from rc4 import Arc4

GAME_CIPHER = bytes.fromhex("586e771de362dc88")
GAME_PLAIN = bytes.fromhex("0102030405060708")
GAME_KEY = bytes.fromhex("41985406")
GAME_FEEDBACK = 0xEA          # [cipher+2], read at 0420497E xor bl,[ecx+2]


# ---------------------------------------------------------------- CBC-RC4 --
# Every frame restarts RC4 from the same key, so the keystream is the same for every frame of
# a peer: generate it once and reuse it (optimization r14; output is byte-identical).
_KS_CACHE = {}            # key -> [Arc4 state, keystream bytes so far]


def _keystream(key, n):
    key = bytes(key)
    e = _KS_CACHE.get(key)
    if e is None:
        if len(_KS_CACHE) >= 256:
            _KS_CACHE.clear()
        e = _KS_CACHE[key] = [Arc4(key), b""]
    if len(e[1]) < n:
        c = e[0]
        e[1] += bytes(c.byte() for _ in range(max(n, 2048) - len(e[1])))
    return e[1]


def cbc_rc4_encrypt(plaintext, key=GAME_KEY, feedback=GAME_FEEDBACK):
    """Game 0x4204934: ct[i] = pt[i] ^ ks[i] ^ fb, fb=ct[i] (fb0=[cipher+2])."""
    # r16 vectorized: ct[i] = fb0 ^ XOR(pt[j]^ks[j], j<=i) -> prefix-XOR over a big integer
    # (log2(n) shift/xor steps).  Byte-identical to the per-byte loop (checked on random data).
    n = len(plaintext)
    if n == 0:
        return b""
    s = _keystream(key, n)
    x = int.from_bytes(plaintext, "big") ^ int.from_bytes(s[:n], "big")
    sh = 8
    while sh < 8 * n:
        x ^= x >> sh
        sh <<= 1
    return (x ^ int.from_bytes(bytes([feedback]) * n, "big")).to_bytes(n, "big")


def cbc_rc4_decrypt(ciphertext, key=GAME_KEY, feedback=GAME_FEEDBACK):
    """Game 0x4204AEA: pt[i] = ct[i] ^ ks[i] ^ fb, fb=ct[i] (the INPUT byte)."""
    # feedback = the previous INPUT byte (0x4204B6A mov dl,[ebx]; 0x4204B6C mov [eax+2],dl),
    # so pt = ct ^ ks ^ (fb0 || ct[:-1]) in one big-integer XOR (r16, byte-identical).
    n = len(ciphertext)
    if n == 0:
        return b""
    s = _keystream(key, n)
    prev = bytes([feedback]) + bytes(ciphertext[:-1])
    return (int.from_bytes(ciphertext, "big") ^ int.from_bytes(s[:n], "big") ^
            int.from_bytes(prev, "big")).to_bytes(n, "big")


# ---------------------------------------------------------------- framing --
def xorshift32(x):
    x &= 0xFFFFFFFF
    x ^= (x << 13) & 0xFFFFFFFF
    x ^= x >> 7
    x ^= (x << 5) & 0xFFFFFFFF
    return x & 0xFFFFFFFF


def py_byte0(flag, clock):
    return ((xorshift32((clock * 1000) & 0xFFFFFFFF) & 0x3F) |
            (0x80 if (flag & 1) else 0)) & 0xBF


def internet_checksum(data):
    n = len(data)                      # r16: struct sum instead of a Python loop (same result)
    s = sum(struct.unpack(">%dH" % (n // 2), bytes(data[:n - (n & 1)]))) if n > 1 else 0
    if n & 1:
        s += data[-1] << 8
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def py_frame(flag, clock, payload, compress_min=0):
    """Reproduce exactly the bytes produced by the game's 0x420ACA2.
    compress_min > 0 (relay only, r14): bodies shorter than that are sent uncompressed without
    trying zlib; the receiver (0x420B13C) reads bit 0x40 and accepts either form."""
    b0 = py_byte0(flag, clock)
    ck = internet_checksum(bytes([b0]) + payload)
    body = struct.pack(">H", ck) + payload
    if len(body) < compress_min:
        return bytes([b0]) + body
    if compress_min:
        # relay only (r16): memLevel 1 skips most of zlib's setup cost (~15 us vs ~45 us);
        # still a valid zlib stream, the receiver only inflates it.
        c = zlib.compressobj(9, zlib.DEFLATED, 15, 1)
        comp = c.compress(body) + c.flush()
    else:
        comp = zlib.compress(body, 9)          # 0x420A7E5 -> compress2(level 9)
    if len(comp) <= len(body):             # 0x420AEEB..0x420AF2B chooses comp
        return bytes([b0 | 0x40]) + comp
    return bytes([b0]) + body


def py_decode(frame):
    """Inverse of py_frame, mirroring 0x420B13C (verify checksum, strip 3)."""
    if len(frame) < 3:
        return None
    b0 = frame[0]
    if b0 & 0x40:                          # compressed body
        try:
            body = zlib.decompress(frame[1:])
        except zlib.error:                 # garbage (e.g. a re-KX from a known address):
            return None                    # reject instead of crashing the relay loop
        b0 &= ~0x40
    else:
        body = frame[1:]
    if len(body) < 2:
        return None
    ck = struct.unpack(">H", body[:2])[0]
    payload = body[2:]
    if internet_checksum(bytes([b0]) + payload) != ck:
        return None
    return payload


def verify():
    mine = cbc_rc4_encrypt(GAME_PLAIN)
    print("python :", mine.hex(" "))
    print("game   :", GAME_CIPHER.hex(" "))
    print("MATCH" if mine == GAME_CIPHER else "MISMATCH")
    return mine == GAME_CIPHER


if __name__ == "__main__":
    assert verify()
