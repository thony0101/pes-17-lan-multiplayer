#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ncl_proto.py -- PES 2017 "ncl" (NclMio) network protocol codec.

Recovered statically from PES2017.exe (see WORKLOG.md, session 2026-10-22).
Everything below is verified against a live client capture (MD5 match).

Layers (client -> server)
-------------------------
1. TCP stream, message frame:

       plain[0:2]  = cmd            (big endian u16)
       plain[2:4]  = length         (big endian u16, payload bytes, <= 0x400)
       plain[4:8]  = sequence       (big endian u32, starts at 1)
       plain[8:24] = MD5( plain[0:8] + payload )       (16 bytes)
       plain[24:]  = payload

   The whole frame (24 + length bytes) is XORed with a 4 byte repeating key:

       KEY4 = 5B 9F 2E 64        (PES2017.exe VA 0x252B9DC)

2. Payload ("NclMsgPackMessage" envelope):

       u32 BE  msgpack length
       u32 BE  msgpack length        (same value again)
       u8      0
       msgpack bytes
       zero padding so that the block is a multiple of 8 bytes

   The payload is encrypted with Blowfish in ECB mode, 8 byte blocks,
   using a 56 byte key (see KEY below).

3. MessagePack map.  Field names are the avs2 property names, e.g.

       {"msgid":"CMD_GET_SVRLIST","rqid":2,"svrtype":"GATE", ...}

Command ids (PES2017.exe table at 0x0207B414, id = index - 11 mod 256)
---------------------------------------------------------------------
    0x5e CmdGetSvrTime        0x5f CmdGetSvrVersion
    0x60 CmdGetSvrList        0x61 CmdGetUrlList
    0x62 CmdGetChallengecodeAccount   0x63 CmdGetChallengecodeMenu
    0x64 CmdLoginAccount      0x65 CmdLoginMenu
    0x66 CmdSendPsid          0x67 CmdSetCurrentPlayer
    0x68 CmdGetPlayerList     0x69 CmdCreatePlayer
    0x6a CmdSetLanguageAccount 0x6b CmdSetLanguageMenu
    0x6c CmdSendIpAndPortNtl  0x6d CmdGetMannerWarn
"""

import base64
import hashlib
import struct
import zlib

try:
    from . import bf_tables
except ImportError:
    import bf_tables

# --------------------------------------------------------------------------
# constants recovered from the executable
# --------------------------------------------------------------------------

XOR_KEY = b"\x5B\x9F\x2E\x64"          # VA 0x252B9DC

# 56 byte Blowfish key, pushed at VA 0x3555E20 and installed through
# NclSystem::SetKey() (VA 0x3B4E6F0) when no session key is present.
KEY = bytes.fromhex(
    "d8890af066c96b40d701aefc436ff9fe"
    "c98998167a74483d3914730c5c01c03c"
    "e28e86e589c4a185f8540651d2eca36b"
    "5c1a40eec5e9daae"
)

MAX_PAYLOAD = 0x400

CMD_NAMES = {
    0x5E: "CmdGetSvrTime",
    0x5F: "CmdGetSvrVersion",
    0x60: "CmdGetSvrList",
    0x61: "CmdGetUrlList",
    0x62: "CmdGetChallengecodeAccount",
    0x63: "CmdGetChallengecodeMenu",
    0x64: "CmdLoginAccount",
    0x65: "CmdLoginMenu",
    0x66: "CmdSendPsid",
    0x67: "CmdSetCurrentPlayer",
    0x68: "CmdGetPlayerList",
    0x69: "CmdCreatePlayer",
    0x6A: "CmdSetLanguageAccount",
    0x6B: "CmdSetLanguageMenu",
    0x6C: "CmdSendIpAndPortNtl",
    0x6D: "CmdGetMannerWarn",
    0x6E: "CmdGetPlayerinfoMyself",
    0x6F: "CmdGetGameTeamList",
    0x57: "CmdJoinOnlineMode",
    0x58: "CmdLeaveOnlineMode",
    0x59: "CmdCheckCheat",
    0x5B: "CmdAuthNpticket",
    0x5C: "CmdAuthOnlinepass",
    0x5D: "CmdGetDlcFilelist",
}


def cmd_name(cmd):
    return CMD_NAMES.get(cmd, "cmd_%02x" % cmd)


# --------------------------------------------------------------------------
# Blowfish (ECB, 8 byte blocks)
# --------------------------------------------------------------------------

class Blowfish(object):
    """Standard Blowfish.  Tables are the pi-digit constants; setkey() derives
    the subkeys exactly like the game's routine at 0x42177DE."""

    def __init__(self, key):
        raw = zlib.decompress(base64.b64decode(bf_tables.B64))
        w = struct.unpack("<1042I", raw)
        self.P = list(w[:18])
        self.S = [list(w[18 + i * 256:18 + (i + 1) * 256]) for i in range(4)]
        self._setkey(key)

    def _F(self, x):
        S = self.S
        return ((((S[0][(x >> 24) & 0xFF] + S[1][(x >> 16) & 0xFF]) & 0xFFFFFFFF)
                 ^ S[2][(x >> 8) & 0xFF]) + S[3][x & 0xFF]) & 0xFFFFFFFF

    def _enc(self, l, r):
        P = self.P
        F = self._F
        for i in range(16):
            l ^= P[i]
            r ^= F(l)
            l, r = r, l
        l, r = r, l
        r ^= P[16]
        l ^= P[17]
        return l & 0xFFFFFFFF, r & 0xFFFFFFFF

    def _dec(self, l, r):
        P = self.P
        F = self._F
        for i in range(17, 1, -1):
            l ^= P[i]
            r ^= F(l)
            l, r = r, l
        l, r = r, l
        r ^= P[1]
        l ^= P[0]
        return l & 0xFFFFFFFF, r & 0xFFFFFFFF

    def _setkey(self, key):
        if not key:
            key = b"\x00"
        j = 0
        for i in range(18):
            v = 0
            for _ in range(4):
                v = ((v << 8) | key[j % len(key)]) & 0xFFFFFFFF
                j += 1
            self.P[i] ^= v
        l = r = 0
        for i in range(0, 18, 2):
            l, r = self._enc(l, r)
            self.P[i] = l
            self.P[i + 1] = r
        for i in range(4):
            for k in range(0, 256, 2):
                l, r = self._enc(l, r)
                self.S[i][k] = l
                self.S[i][k + 1] = r

    def encrypt(self, data):
        if len(data) % 8:
            data = data + b"\x00" * (8 - len(data) % 8)
        out = []
        for i in range(0, len(data), 8):
            l, r = struct.unpack(">II", data[i:i + 8])
            l, r = self._enc(l, r)
            out.append(struct.pack(">II", l, r))
        return b"".join(out)

    def decrypt(self, data):
        if len(data) % 8:
            data = data + b"\x00" * (8 - len(data) % 8)
        out = []
        for i in range(0, len(data), 8):
            l, r = struct.unpack(">II", data[i:i + 8])
            l, r = self._dec(l, r)
            out.append(struct.pack(">II", l, r))
        return b"".join(out)


_CIPHER = None


def cipher():
    global _CIPHER
    if _CIPHER is None:
        _CIPHER = Blowfish(KEY)
    return _CIPHER


# --------------------------------------------------------------------------
# MessagePack (the subset the game uses)
# --------------------------------------------------------------------------

class MsgPackError(Exception):
    pass


def packb(obj):
    out = []
    _pack(obj, out)
    return b"".join(out)


def _pack(o, out):
    if o is None:
        out.append(b"\xc0")
    elif o is True:
        out.append(b"\xc3")
    elif o is False:
        out.append(b"\xc2")
    elif isinstance(o, int):
        if 0 <= o <= 0x7F:
            out.append(bytes([o]))
        elif -32 <= o < 0:
            out.append(bytes([o & 0xFF]))
        elif 0 <= o <= 0xFF:
            out.append(b"\xcc" + struct.pack(">B", o))
        elif 0 <= o <= 0xFFFF:
            out.append(b"\xcd" + struct.pack(">H", o))
        elif 0 <= o <= 0xFFFFFFFF:
            out.append(b"\xce" + struct.pack(">I", o))
        elif o >= 0:
            out.append(b"\xcf" + struct.pack(">Q", o))
        elif -0x80 <= o:
            out.append(b"\xd0" + struct.pack(">b", o))
        elif -0x8000 <= o:
            out.append(b"\xd1" + struct.pack(">h", o))
        elif -0x80000000 <= o:
            out.append(b"\xd2" + struct.pack(">i", o))
        else:
            out.append(b"\xd3" + struct.pack(">q", o))
    elif isinstance(o, float):
        out.append(b"\xcb" + struct.pack(">d", o))
    elif isinstance(o, (bytes, bytearray)):
        b = bytes(o)
        n = len(b)
        if n <= 0xFF:
            out.append(b"\xc4" + struct.pack(">B", n) + b)
        elif n <= 0xFFFF:
            out.append(b"\xc5" + struct.pack(">H", n) + b)
        else:
            out.append(b"\xc6" + struct.pack(">I", n) + b)
    elif isinstance(o, str):
        b = o.encode("utf-8", "surrogateescape")   # round-trips raw blob bytes
        n = len(b)
        if n <= 31:
            out.append(bytes([0xA0 | n]))
        elif n <= 0xFF:
            out.append(b"\xd9" + struct.pack(">B", n))
        elif n <= 0xFFFF:
            out.append(b"\xda" + struct.pack(">H", n))
        else:
            out.append(b"\xdb" + struct.pack(">I", n))
        out.append(b)
    elif isinstance(o, (list, tuple)):
        n = len(o)
        if n <= 15:
            out.append(bytes([0x90 | n]))
        elif n <= 0xFFFF:
            out.append(b"\xdc" + struct.pack(">H", n))
        else:
            out.append(b"\xdd" + struct.pack(">I", n))
        for x in o:
            _pack(x, out)
    elif isinstance(o, dict):
        n = len(o)
        if n <= 15:
            out.append(bytes([0x80 | n]))
        elif n <= 0xFFFF:
            out.append(b"\xde" + struct.pack(">H", n))
        else:
            out.append(b"\xdf" + struct.pack(">I", n))
        for k, v in o.items():
            _pack(k, out)
            _pack(v, out)
    else:
        raise MsgPackError("cannot pack %r" % (type(o),))


def unpackb(data, offset=0):
    """Return (object, next_offset)."""
    if offset >= len(data):
        raise MsgPackError("truncated")
    c = data[offset]
    offset += 1
    if c <= 0x7F:
        return c, offset
    if c >= 0xE0:
        return c - 0x100, offset
    if 0x80 <= c <= 0x8F:
        obj = {}
        for _ in range(c & 0x0F):
            k, offset = unpackb(data, offset)
            v, offset = unpackb(data, offset)
            obj[k] = v
        return obj, offset
    if 0x90 <= c <= 0x9F:
        arr = []
        for _ in range(c & 0x0F):
            v, offset = unpackb(data, offset)
            arr.append(v)
        return arr, offset
    if 0xA0 <= c <= 0xBF:
        n = c & 0x1F
        return data[offset:offset + n].decode("utf-8", "surrogateescape"), offset + n
    if c == 0xC0:
        return None, offset
    if c == 0xC2:
        return False, offset
    if c == 0xC3:
        return True, offset
    if c == 0xC4:
        n = data[offset]
        return data[offset + 1:offset + 1 + n], offset + 1 + n
    if c == 0xC5:
        n = struct.unpack_from(">H", data, offset)[0]
        return data[offset + 2:offset + 2 + n], offset + 2 + n
    if c == 0xC6:
        n = struct.unpack_from(">I", data, offset)[0]
        return data[offset + 4:offset + 4 + n], offset + 4 + n
    if c == 0xCA:
        return struct.unpack_from(">f", data, offset)[0], offset + 4
    if c == 0xCB:
        return struct.unpack_from(">d", data, offset)[0], offset + 8
    if c == 0xCC:
        return data[offset], offset + 1
    if c == 0xCD:
        return struct.unpack_from(">H", data, offset)[0], offset + 2
    if c == 0xCE:
        return struct.unpack_from(">I", data, offset)[0], offset + 4
    if c == 0xCF:
        return struct.unpack_from(">Q", data, offset)[0], offset + 8
    if c == 0xD0:
        return struct.unpack_from(">b", data, offset)[0], offset + 1
    if c == 0xD1:
        return struct.unpack_from(">h", data, offset)[0], offset + 2
    if c == 0xD2:
        return struct.unpack_from(">i", data, offset)[0], offset + 4
    if c == 0xD3:
        return struct.unpack_from(">q", data, offset)[0], offset + 8
    if c == 0xD9:
        n = data[offset]
        return data[offset + 1:offset + 1 + n].decode("utf-8", "surrogateescape"), offset + 1 + n
    if c == 0xDA:
        n = struct.unpack_from(">H", data, offset)[0]
        return data[offset + 2:offset + 2 + n].decode("utf-8", "surrogateescape"), offset + 2 + n
    if c == 0xDB:
        n = struct.unpack_from(">I", data, offset)[0]
        return data[offset + 4:offset + 4 + n].decode("utf-8", "surrogateescape"), offset + 4 + n
    if c == 0xDC:
        n = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        arr = []
        for _ in range(n):
            v, offset = unpackb(data, offset)
            arr.append(v)
        return arr, offset
    if c == 0xDD:
        n = struct.unpack_from(">I", data, offset)[0]
        offset += 4
        arr = []
        for _ in range(n):
            v, offset = unpackb(data, offset)
            arr.append(v)
        return arr, offset
    if c == 0xDE:
        n = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        obj = {}
        for _ in range(n):
            k, offset = unpackb(data, offset)
            v, offset = unpackb(data, offset)
            obj[k] = v
        return obj, offset
    if c == 0xDF:
        n = struct.unpack_from(">I", data, offset)[0]
        offset += 4
        obj = {}
        for _ in range(n):
            k, offset = unpackb(data, offset)
            v, offset = unpackb(data, offset)
            obj[k] = v
        return obj, offset
    raise MsgPackError("unsupported type 0x%02x at 0x%x" % (c, offset - 1))


# --------------------------------------------------------------------------
# payload envelope
# --------------------------------------------------------------------------

def payload_encode(obj, encrypt=True):
    """Wrap a message in the 9-byte envelope.

    `encrypt=False` produces the plaintext variant used by the cmd 0x10
    message class (the client does not attach a cipher for that class).
    """
    mp = packb(obj)
    body = struct.pack(">IIB", len(mp), len(mp), 0) + mp
    if len(body) + 7 > MAX_PAYLOAD:
        # Too big for one frame (NclMio rejects payloads > 0x400).  The
        # envelope supports zlib: the client's parser (0x3B538FC..0x3B53B89)
        # reads u32 len1, u32 len2, u8 flag, then len1 bytes; when flag != 0
        # it calls zlib 1.2.8 uncompress() (0x2B7ABB5) into a len2 buffer.
        z = zlib.compress(mp, 9)
        body = struct.pack(">IIB", len(z), len(mp), 1) + z
    if len(body) % 8:
        body += b"\x00" * (8 - len(body) % 8)
    if not encrypt:
        return body
    return cipher().encrypt(body)


def payload_decode(payload):
    """Decrypt + unwrap.  Returns (dict, msgpack_length)."""
    raw = cipher().decrypt(payload)
    if len(raw) < 9:
        raise MsgPackError("payload too short (%d)" % len(raw))
    n1 = struct.unpack_from(">I", raw, 0)[0]
    n2 = struct.unpack_from(">I", raw, 4)[0]
    typ = raw[8]
    if typ:
        # zlib-compressed body: len1 = compressed, len2 = original size
        mp = zlib.decompress(raw[9:9 + n1])
        if len(mp) != n2:
            raise MsgPackError("inflated %d bytes, header says %d" % (len(mp), n2))
        obj, end = unpackb(mp, 0)
        return obj, n2, typ, raw
    if n1 != n2:
        raise MsgPackError("envelope length mismatch %d != %d" % (n1, n2))
    if 9 + n1 > len(raw):
        raise MsgPackError("envelope length %d exceeds payload" % n1)
    obj, end = unpackb(raw, 9)
    if end - 9 != n1:
        raise MsgPackError("msgpack consumed %d, header says %d" % (end - 9, n1))
    return obj, n1, typ, raw


# --------------------------------------------------------------------------
# frame
# --------------------------------------------------------------------------

class FrameError(Exception):
    pass


def frame_decode(wire, verify_md5=True):
    """Decode one complete frame (24 + length bytes).

    Returns dict(cmd, seq, length, payload, plain, md5_ok)."""
    if len(wire) < 24:
        raise FrameError("frame too short (%d)" % len(wire))
    plain = bytes(wire[i] ^ XOR_KEY[i % 4] for i in range(len(wire)))
    cmd = struct.unpack_from(">H", plain, 0)[0]
    length = struct.unpack_from(">H", plain, 2)[0]
    seq = struct.unpack_from(">I", plain, 4)[0]
    if length > MAX_PAYLOAD:
        raise FrameError("length %d > %d" % (length, MAX_PAYLOAD))
    if len(wire) < 24 + length:
        raise FrameError("frame truncated: have %d, need %d" % (len(wire), 24 + length))
    md5_wire = plain[8:24]
    payload = plain[24:24 + length]
    md5_calc = hashlib.md5(plain[0:8] + payload).digest()
    return {
        "cmd": cmd,
        "cmd_name": cmd_name(cmd),
        "length": length,
        "seq": seq,
        "payload": payload,
        "plain": plain[:24 + length],
        "md5_ok": (md5_calc == md5_wire),
        "md5_wire": md5_wire.hex(),
        "md5_calc": md5_calc.hex(),
    }


def frame_encode(cmd, seq, payload, xor_key=XOR_KEY):
    """Build a wire frame from a binary payload (already encrypted/padded)."""
    if len(payload) > MAX_PAYLOAD:
        raise FrameError("payload %d > %d" % (len(payload), MAX_PAYLOAD))
    hdr = struct.pack(">HHI", cmd, len(payload), seq & 0xFFFFFFFF)
    md5 = hashlib.md5(hdr + payload).digest()
    plain = hdr + md5 + payload
    return bytes(plain[i] ^ xor_key[i % 4] for i in range(len(plain)))


def frame_encode_obj(cmd, seq, obj):
    return frame_encode(cmd, seq, payload_encode(obj))


# --------------------------------------------------------------------------
# stream helper
# --------------------------------------------------------------------------

def peek_length(buf):
    """Return the payload length of the frame at the start of buf, or None."""
    if len(buf) < 8:
        return None
    plain = bytes(buf[i] ^ XOR_KEY[i % 4] for i in range(8))
    return struct.unpack_from(">H", plain, 2)[0]


# --------------------------------------------------------------------------
# self test
# --------------------------------------------------------------------------

if __name__ == "__main__":
    # live capture from docs/GATE_HANDOFF.md section 5
    wire = bytes.fromhex(
        "5bff2ee45b9f2e65ebc056195ccf14d4c949437d632c4e73214b2ac45d8523c3"
        "adef0d0e3eb0f485118e8f13a3b9d1d5aad9728708edf459799541ce3b2761e4"
        "5903ef05799fb23d6c13a6fdc66f3f80b3e9c8a7d18b5cabb5b1b9f90194a3ea"
        "6da22245786a95c3f9e13fc970f38c18c95e37d7da174b924bd671369e1ea1f4"
        "e64cb86bf1c16d94a18bf3b867cb871ad7e11763ee1e4042")
    f = frame_decode(wire)
    print("cmd        : 0x%02x %s" % (f["cmd"], f["cmd_name"]))
    print("length     : %d" % f["length"])
    print("seq        : %d" % f["seq"])
    print("md5 ok     : %s" % f["md5_ok"])
    obj, n, typ, raw = payload_decode(f["payload"])
    print("msgpack len: %d (type byte %d)" % (n, typ))
    print("decoded    : %r" % (obj,))

    # round trip
    wire2 = frame_encode(f["cmd"], 1, payload_encode(obj))
    print("roundtrip  : %s" % ("identical" if wire2 == wire else "DIFFERS"))
