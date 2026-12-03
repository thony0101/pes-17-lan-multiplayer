#!/usr/bin/env python3
"""Textbook RC4, independent reimplementation for the round-4 cross-check.

This module is NOT evidence on its own. The evidence is the game's own KSA
and PRGA running in Unicorn (dis/04204655.txt, dis/0420485B.txt). This file
only satisfies rule 0.1 point 4: given the same key, reproduce the bytes the
game produced.
"""

class Arc4:
    def __init__(self, key):
        assert isinstance(key, bytes) and len(key) > 0
        S = list(range(256))
        j = 0
        n = len(key)
        for i in range(256):
            j = (j + S[i] + key[i % n]) & 0xFF
            S[i], S[j] = S[j], S[i]
        self.S = S
        self.i = 0
        self.j = 0

    def byte(self):
        self.i = (self.i + 1) & 0xFF
        self.j = (self.j + self.S[self.i]) & 0xFF
        S = self.S
        S[self.i], S[self.j] = S[self.j], S[self.i]
        return S[(S[self.i] + S[self.j]) & 0xFF]

    def crypt(self, data):
        return bytes(b ^ self.byte() for b in data)


# Key from prompt section 2.1 -- never a placeholder.
KX_KEY = bytes.fromhex("a977d392db0e55b99d1641c2d4f82739")
GAME_KEYSTREAM_16 = bytes.fromhex("0c9a6d3f7e16ad66b8c9c20d01ca3a87")


def verify():
    ks = bytes([Arc4(KX_KEY).byte() for _ in range(1)])  # first byte only for shape
    c = Arc4(KX_KEY)
    full = bytes([c.byte() for _ in range(16)])
    print("game  PRGA[0:16]:", GAME_KEYSTREAM_16.hex(" "))
    print("python PRGA[0:16]:", full.hex(" "))
    print("MATCH" if full == GAME_KEYSTREAM_16 else "MISMATCH")
    return full == GAME_KEYSTREAM_16


if __name__ == "__main__":
    assert verify()
