#!/usr/bin/env python3
"""T3 - session-key derivation and the KX message layer.

SECOND check only (rule 0.1 point 4): the bytes are produced by PES2017.exe's
own code in Unicorn (emu_keys.py / link_emu.py).  This module reproduces them.

Everything below is derived from instructions, not guessed:

  * xorshift32 (shifts 13/7/5) appears at
      0420BCF6..0420BD1E  (0x420BCB0 active output)
      0420C1BF..0420C1D8  (0x420C08D passive receive)
      0420C219..0420C22C  (0x420C08D share loop)
  * The share-byte folding `mul 0x80808081 / shr edx,7 / add dl,bl`
    is at 0420C22E..0420C23E and yields ((x>>8) + x) & 0xff, which equals the
    magic-number form used here bit-for-bit (verified on 3 clock pairs).
  * 0x420C08D (passive receive) does:
        nonce = ntohl(RC4(KX)(wire_payload))          ; 0420C1A1..0420C1AE
        seed  = xorshift32(timeGetTime*1000) + nonce  ; 0420C1B4..0420C1E6
        share[i] = fold(xorshift32 iterated on seed)  ; 0420C1EE..0420C252
    so the PASSIVE side's stored share == the session key, and it SENDS that
    share back as its own KX payload (inner RC4 layer).
  * 0x420C2F4 (active receive) does:
        own_vector = RC4(KX)(wire_payload)            ; 0420C3AB..0420C3F4
    i.e. the active side stores what the passive side sent verbatim, which is
    exactly the session key.  Hence both Secure ctors (0x42038C2 via
    0x41F211F/0x41F220D) are keyed with the same 4 bytes.

Consequence (what the relay uses):
        session_key = fold4( xorshift32(t_passive*1000)
                             + xorshift32(t_client*1000) )
where t_client is recoverable from the client's message alone, because the
inner plaintext is big-endian(xorshift32(t_client*1000)).

No placeholder keys: KX_KEY is the 16-byte default from prompt section 2.1 /
bytes at 0x227BBB0.
"""
import struct

from rc4 import Arc4

MASK = 0xFFFFFFFF

# 2.1: bytes at 0x227BBB0, installed by 0x420BFE4 -> 0x4202920.
KX_KEY = bytes.fromhex("a977d392db0e55b99d1641c2d4f82739")
KX_FEEDBACK = 0xEA          # [cipher+2] at 0420497E

KEY_LEN = 4                 # 4-byte session key folded by 0x420C219..0x420C252 (NOT share_len)
# Round-9 T1f: the PX link's cfg+0x74 (owner+0x24) is 0x100 = 256 in the
# real game (0x35762FC case A=0).  This is the KX share-vector length: the
# passive reply m2 is 3+256 = 259 bytes and the client stores it in a
# 256-byte vector (0x0420C387 -> 0x359C412, size = [exchanger+0] = cfg+0x74).
# It is NOT the 4-byte session-key fold (KEY_LEN above) and NOT derived from
# the 36 captures, which are all 7-byte client m1 frames with a hard-coded
# 4-byte inner payload (0x0420BD29 mov ebx,4).
SHARE_LEN = 0x100           # default for relay LinkOwner / kps_relay passive reply


def xorshift32(x):
    x &= MASK
    x ^= (x << 13) & MASK
    x ^= x >> 7
    x ^= (x << 5) & MASK
    return x & MASK


def _fold(x):
    """0420C22E..0420C23E: (mul 0x80808081; shr edx,7; add dl,bl) & 0xff."""
    hi = ((0x80808081 * x) >> 39) & 0xFF
    return (hi + (x & 0xFF)) & 0xFF


def key_bytes(seed, n=KEY_LEN):
    """The share bytes 0x420C08D appends for one seed value.

    `n` is the KX share length (cfg+0x74 / SHARE_LEN).  The client m1 is
    hard-coded to 4 bytes in the exe (0x0420BD29 mov ebx,4), but the passive
    reply m2 uses the full 0x100-byte share in a real game.
    """
    x = seed & MASK
    out = bytearray()
    for _ in range(n):
        x = xorshift32(x)
        out.append(_fold(x))
    return bytes(out)


def session_key(active_time, passive_time):
    """Shared key for the three-argument form (both clocks known)."""
    a = xorshift32((active_time * 1000) & MASK)
    p = xorshift32((passive_time * 1000) & MASK)
    return key_bytes((a + p) & MASK)


def client_nonce(inner_plain):
    """Recover xorshift32(t_client*1000) from the inner-RC4 plaintext."""
    if len(inner_plain) != KEY_LEN:
        raise ValueError("inner plaintext must be %d bytes" % KEY_LEN)
    return int.from_bytes(inner_plain, "big")


def passive_session_key(passive_time, inner_plain):
    """What the passive side (relay) computes from one client message."""
    n = client_nonce(inner_plain)
    p = xorshift32((passive_time * 1000) & MASK)
    return key_bytes((n + p) & MASK)


def passive_share(passive_time, inner_plain, n=SHARE_LEN):
    """The full 0x100-byte share the passive side sends back in m2 (T1f).

    The 4-byte session key is key_bytes(seed, 4); the m2 reply carries
    key_bytes(seed, 0x100) — verified byte-for-byte against the game's
    exchanger share vector (0x0420BF49 -> 0x0420C387).  Using the wrong
    length makes the client fail the check at 0x0420C433 (inlen !=
    [exchanger+0]) and end in LinkControllerStateClosed.
    """
    nonce = client_nonce(inner_plain)
    p = xorshift32((passive_time * 1000) & MASK)
    return key_bytes((nonce + p) & MASK, n)


def active_share(active_time):
    """Inner plaintext the active side sends: big-endian xorshift32(t*1000)."""
    return xorshift32((active_time * 1000) & MASK).to_bytes(KEY_LEN, "big")


# --------------------------------------------------------------------------
# KX wire layer:  wire = CBC_RC4_KX( frame( RC4_KX(inner) ) )
# --------------------------------------------------------------------------
def kx_inner_crypt(data):
    """Inner layer, plain RC4 with the KX key (fresh KSA per message).

    Matches 0x420C08D's `call 0x4204655` + `xor al,[edx+ebx]` loop and
    0x420C2F4's 0x42048BB bulk decrypt: the stream starts at offset 0.
    """
    return Arc4(KX_KEY).crypt(data)


def kx_wrap(inner, flag=1, clock=0):
    """Build the wire bytes for one KX message."""
    import kps_secure as ks
    payload = kx_inner_crypt(inner)
    frame = ks.py_frame(flag, clock, payload)
    return ks.cbc_rc4_encrypt(frame, KX_KEY, KX_FEEDBACK)


def kx_unwrap(wire):
    """Return (inner_plaintext, flag, clock_hint) from wire bytes."""
    import kps_secure as ks
    frame = ks.cbc_rc4_decrypt(wire, KX_KEY, KX_FEEDBACK)
    payload = ks.py_decode(frame)
    if payload is None:
        raise ValueError("KX frame did not decode")
    return kx_inner_crypt(payload), frame[0] & 0x3F, None


# --------------------------------------------------------------------------
def verify():
    """Cross-check against emu_keys.py's captured values (3 clock pairs)."""
    cases = [
        (0x100000, 0x200000, "41985406"),
        (0x123456, 0xABCDEF, "cad002a3"),
        (0x000005, 0x600000, "7ac4638c"),
    ]
    ok = True
    for ta, tp, exp in cases:
        got = session_key(ta, tp).hex()
        ok = ok and (got == exp)
        print("  tA=%06X tB=%06X  key=%s  expected=%s  %s"
              % (ta, tp, got, exp, "OK" if got == exp else "MISMATCH"))
    # passive-side path must agree with the active-side path
    for ta, tp, _ in cases:
        inner = active_share(ta)
        got = passive_session_key(tp, inner).hex()
        exp = session_key(ta, tp).hex()
        ok = ok and (got == exp)
        print("  passive(t=%06X, inner=%s) = %s  %s"
              % (tp, inner.hex(), got, "OK" if got == exp else "MISMATCH"))
    print("kps_keys.verify:", "OK" if ok else "FAIL")
    return ok


if __name__ == "__main__":
    raise SystemExit(0 if verify() else 1)
