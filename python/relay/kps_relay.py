#!/usr/bin/env python3
"""PES2017 KPS relay — round 9 / T8.  Standard library only at runtime.

Per client address (one KPS link each):
  1. KX        : passive key exchange (outer key + kx key; proven by 36/36 captures).
  2. Secure    : Python CBC-RC4 frame cipher + frame (kps_secure, byte-exact to 0x420ACA2/0x420B13C).
  3. lltcp     : kps_lltcp.Peer — L1 seq, per-kind data seq / acks / resend, key-0 0x90 once,
                 key-1 OPEN -> OPEN-ACK, keep-alive 0x08 every 5 s, idle drop 10 s.
  4. Session   : relay id 0, clients get member ids 1..31 in join order.  When a client's key 5
                 is open the relay sends session_body(own, 0, others) on key 5 (client core ->
                 state 3, 041AB931) and the full updated member list to every other member.
  5. Game data : keys 6..15.  A message that starts with a mode-1 "to" header (0x8000|to<<9) goes
                 to that member with the header rewritten to "from" (0x4000|from<<4); any other
                 message is forwarded to every other member with a "from" header prepended (the game's only
                 receive 0x41AB61C needs it).
                 Data for a member waits until that member has opened the key AND sent its first
                 record on it (the client drops records for kinds it has no handler for yet).
Facts and ADDRs: RELAY_SPEC.md / PROGRESS.md (T3..T7).
"""
import struct
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kps_secure as ks       # before uc (relay_re3 path collision)
import kps_keys as kk
import kps_lltcp as LL
import kps_decode as KD
import capture_test
from rc4 import Arc4

HERE = os.path.dirname(os.path.abspath(__file__))
FEEDBACK0 = 0xEA
KX_KEY = bytes.fromhex(capture_test.DEFAULT_KX_KEY.hex())
OUTER_KEY_FILE = os.path.join(HERE, "real_key_emulated.txt")
RELAY_ID = 0
KEEPALIVE_MS = 5000
TICK_MS = 10               # r14: was 100; resend timers are checked this often
STATS_MS = 30000          # r14: periodic per-peer RTT / resend summary
FLUSH_S = 0.5             # r14: log is buffered and flushed this often


def now_ms_clock():
    # r14: perf_counter, not monotonic (monotonic only ticks every ~15.6 ms on Windows)
    return int(time.perf_counter() * 1000)
COMPRESS_MIN = 64          # r14: shorter frame bodies are sent uncompressed (never smaller anyway)
MAX_PENDING = 256          # per member and key, while it has not opened that key


def proven_outer_key():
    with open(OUTER_KEY_FILE) as f:
        return bytes.fromhex(f.read().strip())


# ------------------------------------------------------------- frame cipher
def frame_encrypt(plaintext, key, fb0=FEEDBACK0):
    return ks.cbc_rc4_encrypt(plaintext, key=key, feedback=fb0)


def frame_decrypt(ciphertext, key, fb0=FEEDBACK0):
    return ks.cbc_rc4_decrypt(ciphertext, key=key, feedback=fb0)


# ----------------------------------------------------------------- KX layer
def kx_inner_crypt(data):
    return Arc4(KX_KEY).crypt(data)


def kx_wrap(inner, flag=1, clock=0, outer_key=None, fb0=FEEDBACK0):
    payload = kx_inner_crypt(inner)
    frame = ks.py_frame(flag, clock, payload)
    return frame_encrypt(frame, outer_key, fb0)


def kx_unwrap(wire, outer_key=None, fb0=FEEDBACK0):
    frame = frame_decrypt(wire, outer_key, fb0)
    payload = ks.py_decode(frame)
    if payload is None:
        raise ValueError("KX frame did not decode")
    return kx_inner_crypt(payload), frame[0] & 0x3F


# ------------------------------------------------------------------- peer
class Peer:
    def __init__(self, addr, clock, outer_key, fb0):
        self.addr = addr
        self.clock = clock
        self.outer_key = outer_key
        self.fb0 = fb0
        self.ready = False
        self.key = None
        self.unknown = 0
        self.member_id = None
        self.session_sent = False
        self.ll = None
        self.last_ka = 0
        self.pending = {}            # kind -> [payload] waiting for the client's handler
        self.ds_reset()

    def ds_reset(self):
        # match data sync on key 10 (MatchOnlineDataSync): the client's stream is a sequence of
        # records [u32 LE size][size-4 bytes]; one record per sync phase.
        self.ds_hdr = b""
        self.ds_need = 0
        self.ds_records = 0          # records this client has started
        self.ds_relay_sent = 0       # empty records the relay (id 0) has sent to this client
        self.rejected = 0

    def accept_kx(self, wire):
        inner, _ = kx_unwrap(wire, self.outer_key, self.fb0)
        if len(inner) != kk.KEY_LEN:
            raise ValueError("inner share length %d" % len(inner))
        # The real game's cfg+0x74 = 0x100: m2 carries the full 256-byte share.
        self.key = kk.passive_share(self.clock, inner, kk.SHARE_LEN)
        self.ready = True
        return kx_wrap(self.key, flag=1, clock=self.clock,
                       outer_key=self.outer_key, fb0=self.fb0)

    def decrypt_secure(self, wire):
        return ks.py_decode(frame_decrypt(wire, self.key, self.fb0))

    def encrypt_secure(self, payload, flag=0):
        return frame_encrypt(ks.py_frame(flag, self.clock, payload, COMPRESS_MIN), self.key, self.fb0)

    def chan_ready(self, kind):
        """Client opened `kind` (key-1 OPEN answered) and has a handler (sent a record on it)."""
        return self.ll.chan_status.get(kind) == 2 and self.ll.k(kind).rx_seen


# ------------------------------------------------------------------ relay
class Relay:
    def __init__(self, log=None, clock_base=0x00500000, outer_key=None, fb0=FEEDBACK0, trace=None):
        self.trace = trace
        self.peers = {}
        self.log = log or (lambda *a, **k: None)
        self.clock_base = clock_base
        self.outer_key = outer_key
        self.fb0 = fb0
        self.stats = dict(routed=0, broadcast=0, dropped=0, resends=0, ll_drops=0)
        # Channel mode per kind (the OPEN message does not carry it).  Seeded from the first
        # real team-lobby run (2026-11-24): key 14 = addressed (every msg has a 0x8000|to<<9
        # header), key 15 = plain broadcast (raw payloads; some start with bytes that LOOK like
        # a header, e.g. 84 00 -> "to=2", and were corrupted when routed as addressed).
        # Any other kind becomes plain the first time a message without a valid header is seen.
        self.addressed_kinds = {14}
        self.plain_kinds = {10, 12, 15}
        # Modes read from the live game's channel map (core+0x54 node+0x18) on 2026-11-24 at the
        # match-loading screen: 9/11/13 = mode 0 (raw: receiver expects NO header; proven in
        # emulation that a prepended header reaches the app as 2 extra bytes), 10/12/15 = mode 2,
        # 14 = mode 1.
        self.raw_kinds = {9, 11, 13}
        # MatchOnlineDataSync (key 10) completes a phase only when it holds a complete record
        # from EVERY id in session list +0x28 (0x41A98E0 = relay id [core+0x91] + members; not
        # own id).  So the relay (id 0) must send its own record each phase: an EMPTY record
        # [04 00 00 00] (size 4 -> expected 0 -> finalizer 0x42D572B marks it done, no data).
        # Proven in emulation: recv(10) returns from=0 data 04000000.
        self.ds_kind = 10
        # With the corrected session ids the data-sync list is "own player + other players"
        # (own record is fed locally by 0x42D5F1C), so the relay must NOT add records.
        self.ds_relay_records = False
        # MatchOnlineCommand (key 9, mode 0).  A CS client sends its raw command bytes "to its
        # own id" = to the server (0x35C6190 role 0).  It reads them back only through the
        # server path 0x35C5B82 -> 0x35CFBF4: payload = [sender_id << 3][command bytes]
        # (byte >> 3 = sender, rest = data, min 1 byte).  The decoder 0x42E4BE5 keeps one
        # stream per sender and the client never feeds its own commands locally (0x42E3EE9
        # only sends; a repeated command is the 1-byte "fa"), so the server echoes every
        # client's commands to ALL members INCLUDING the sender.
        self.cmd_kind = 9
        self.server_only_kinds = {11}      # client -> server only (no client reader exists)
        self.hexlog = {9, 10, 11, 12, 13}          # log payload bytes on the match-load channels

    # -- members -------------------------------------------------------
    def members(self):
        return {p.member_id: p for p in self.peers.values() if p.member_id is not None}

    def _new_member_id(self):
        used = set(self.members())
        for i in range(1, 32):
            if i not in used:
                return i
        return None                                   # ids are 5 bits; 0 is the relay

    def _session_msgs(self, now_ms):
        """(re)send the session message to every session member whose list changed."""
        out = []
        for p in self.peers.values():
            if (p.ll and not p.session_sent and p.ll.chan_status.get(LL.K_SESSION) == 2
                    and p.ll.k(LL.K_SESSION).rx_seen):
                mid = self._new_member_id()          # assigned only when the session starts
                if mid is None:
                    self.log("[%s] session refused: 31 members already" % (p.addr,))
                    continue
                p.member_id = mid
                p.session_sent = True
                p.session_list = None
        live = {mid: p for mid, p in self.members().items() if p.session_sent}
        for mid, p in live.items():
            others = sorted(m for m in live if m != mid)
            if getattr(p, "session_list", None) != others:
                p.session_list = others
                p.ll.now_ms = now_ms
                # 2026-11-24 (live memory + static): the 0xC0|id element ([core+0x91]) is the
                # client's OWN PLAYER id (session vt+0x1C 0x41A7D98 -> match code 0x42D78D4,
                # data-sync list vt+0x28 = [+0x91] + members), and the plain id element
                # ([core+0x31], vt+0x24 0x41A956E) is the SERVER id that mode-0 sends target.
                # Earlier builds had them swapped: every client believed it was player 0.
                body = LL.session_body(RELAY_ID, mid, others)     # (server id, player id, others)
                out.append((p, p.ll.send(LL.K_SESSION, body)))
                self.log("[%s] session player=%d server=%d members=%s body=%s"
                         % (p.addr, mid, RELAY_ID, others, body.hex()))
        return out

    # -- game data routing ---------------------------------------------
    def _datasync(self, src, data):
        q = 0
        while q < len(data):
            if src.ds_need == 0:
                take = min(4 - len(src.ds_hdr), len(data) - q)
                src.ds_hdr += data[q:q + take]; q += take
                if len(src.ds_hdr) == 4:
                    size = struct.unpack("<I", src.ds_hdr)[0]
                    src.ds_hdr = b""
                    src.ds_need = max(size - 4, 0)
                    src.ds_records += 1
                    self.log("[%s] datasync record #%d starts, size %d" % (src.addr, src.ds_records, size))
            else:
                take = min(src.ds_need, len(data) - q)
                src.ds_need -= take; q += take
        if not self.ds_relay_records:
            return
        target = max([p.ds_records for p in self.peers.values()] + [0])
        for mid, p in self.members().items():
            while p.ds_relay_sent < target:
                self._queue(p, self.ds_kind, LL.member_hdr_build(frm=0) + b"\x04\x00\x00\x00")
                p.ds_relay_sent += 1
                self.log("[%s] relay empty datasync record #%d sent" % (p.addr, p.ds_relay_sent))

    def _route(self, src, kind, data):
        mem = self.members()
        if kind == self.ds_kind:
            self._datasync(src, data)
        if kind in self.hexlog:
            self.log("[%s] kind %d DATA %d B: %s" % (src.addr, kind, len(data), data[:64].hex()))
        if kind == self.cmd_kind and src.member_id is not None:
            wrapped = bytes([(src.member_id & 0x1F) << 3]) + data
            for mid, dst in mem.items():
                self._queue(dst, kind, wrapped)
            self.stats["broadcast"] += 1
            return
        if kind in self.server_only_kinds:
            self.log("[%s] kind %d to server (%d B): consumed" % (src.addr, kind, len(data)))
            return
        if kind in self.raw_kinds:
            n = 0
            for mid, dst in mem.items():
                if dst is not src:
                    self._queue(dst, kind, data); n += 1
            self.stats["broadcast" if n else "dropped"] += 1
            self.log("[%s] kind %d raw broadcast to %d member(s) (%d B)" % (src.addr, kind, n, len(data)))
            return
        to, frm, payload = LL.member_hdr_parse(data) if len(data) >= 2 else (None, None, b"")
        hdr_ok = len(data) >= 2 and to is not None and frm is None and (data[1] & 0x0F) == 0
        if kind not in self.plain_kinds and kind not in self.addressed_kinds and not hdr_ok:
            self.plain_kinds.add(kind)
            self.log("[%s] kind %d learned as PLAIN (msg without member header)" % (src.addr, kind))
        if kind not in self.plain_kinds and hdr_ok:
            if to in mem and to != src.member_id:
                dst = mem[to]
                fwd = LL.member_hdr_build(frm=src.member_id) + payload
                self._queue(dst, kind, fwd)
                self.stats["routed"] += 1
                self.log("[%s] kind %d to member %d (%d B)" % (src.addr, kind, to, len(payload)))
            else:
                self.stats["dropped"] += 1
                self.log("[%s] kind %d to UNKNOWN member %s: dropped (%d B)" % (src.addr, kind, to, len(payload)))
            return
        if kind in self.addressed_kinds:
            self.stats["dropped"] += 1
            self.log("[%s] kind %d addressed kind but bad header %s: dropped" % (src.addr, kind, data[:2].hex()))
            return
        # Plain sends (mode 2/3 via core 0x41AB39E) carry no header, but the game's only
        # receive 0x41AB61C requires one with "from" present (0x41B128B), so prepend it.
        fwd = LL.member_hdr_build(frm=src.member_id) + data
        n = 0
        for mid, dst in mem.items():
            if dst is src:
                continue
            self._queue(dst, kind, fwd)
            n += 1
        self.stats["broadcast" if n else "dropped"] += 1
        self.log("[%s] kind %d broadcast to %d member(s) (%d B)" % (src.addr, kind, n, len(data)))

    def _queue(self, dst, kind, data):
        q = dst.pending.setdefault(kind, [])
        if len(q) >= MAX_PENDING:
            q.pop(0)
            self.stats["dropped"] += 1
        q.append(data)

    def _flush(self, p, now_ms):
        out = []
        for kind, q in p.pending.items():
            while q and p.chan_ready(kind):
                p.ll.now_ms = now_ms
                out.append(p.ll.send(kind, q.pop(0)))
        return [(p, o) for o in out]

    # -- wire ----------------------------------------------------------
    def _wire(self, pairs):
        if self.trace:
            for p, plain in pairs:
                self.trace("[%s] -> %s" % (p.addr, KD.fmt(KD.decode(plain))))
        return [(p.addr, p.encrypt_secure(plain)) for p, plain in pairs]

    def handle(self, addr, data, now_ms=None):
        now_ms = now_ms_clock() if now_ms is None else now_ms
        out = []
        peer = self.peers.get(addr)
        if peer is None:
            peer = Peer(addr, self.clock_base + len(self.peers) * 0x00100000, self.outer_key, self.fb0)
            peer.created_ms = now_ms
            self.peers[addr] = peer
        if not peer.ready:
            try:
                m2 = peer.accept_kx(data)
            except Exception as ex:
                peer.unknown += 1
                self.log("[%s] %d-byte datagram not KPS (%s) [unknown]" % (addr, len(data), ex))
                if peer.unknown > 8:
                    del self.peers[addr]
                return out
            peer.ll = LL.Peer(now_ms)
            peer.last_ka = now_ms
            self.log("[%s] KX complete" % (addr,))
            out.append((addr, m2))
            return out
        plain = peer.decrypt_secure(data)
        if plain is None:
            peer.rejected += 1
            # a client that restarted sends a fresh KX m1: start over for this address
            try:
                kx_unwrap(data, self.outer_key, self.fb0)
                self.log("[%s] new KX from a known address: resetting peer" % (addr,))
                del self.peers[addr]
                return self.handle(addr, data, now_ms)
            except Exception:
                self.log("[%s] Secure frame rejected (%d bytes)" % (addr, len(data)))
                return out
        if self.trace:
            self.trace("[%s] <- %s" % (addr, KD.fmt(KD.decode(plain))))
        replies = peer.ll.on_inbound(now_ms, plain)
        while LL.LAST_BODY_B:
            k, bb = LL.LAST_BODY_B.pop(0)
            self.log("[%s] kind %d body B %d B: %s" % (addr, k, len(bb), bb[:48].hex()))
        if self.ds_kind in peer.ll.opened:
            # a new match (key 10 opened again): start the data-sync bookkeeping over
            peer.ds_reset()
            self.log("[%s] key %d opened: datasync state reset" % (addr, self.ds_kind))
        peer.ll.opened = []
        self._drain_ll_log(peer)
        pairs = [(peer, r) for r in replies]
        for kind, d in peer.ll.app_in:
            if kind > LL.K_SESSION:
                self._route(peer, kind, d)
            else:
                self.log("[%s] kind %d data from client ignored: %s" % (addr, kind, d.hex()))
        peer.ll.app_in = []
        pairs += self._session_msgs(now_ms)
        for p in list(self.peers.values()):
            if p.ll:
                pairs += self._flush(p, now_ms)
        return out + self._wire(pairs)

    def _drain_ll_log(self, p):
        """r14: the LL layer's notes list grew forever; print resends/drops, discard the rest."""
        for line in p.ll.log:
            if line.startswith(("resend", "peer drop")):
                self.stats["resends" if line[0] == "r" else "ll_drops"] += 1
                self.log("[%s] %s" % (p.addr, line))
        p.ll.log = []

    def tick(self, now_ms=None):
        """Call every ~100 ms: keep-alive, resends, idle drop, queued data."""
        now_ms = now_ms_clock() if now_ms is None else now_ms
        pairs = []
        for addr, p in list(self.peers.items()):
            if not p.ll:
                if now_ms - getattr(p, "created_ms", now_ms) >= 10000:
                    del self.peers[addr]                 # never completed KX (stray traffic)
                continue
            resends, dropped = p.ll.tick(now_ms)
            self._drain_ll_log(p)
            if dropped:
                self.log("[%s] idle 10 s: dropping member %s" % (addr, p.member_id))
                del self.peers[addr]
                continue
            pairs += [(p, r) for r in resends]
            if p.ll.syn_answered and now_ms - p.last_ka >= KEEPALIVE_MS:
                p.last_ka = now_ms
                p.ll.now_ms = now_ms
                pairs.append((p, p.ll.keepalive()))
        if now_ms - getattr(self, "last_stats", 0) >= STATS_MS:
            self.last_stats = now_ms
            for p in self.peers.values():
                if p.ll:
                    self.log("[%s] stats member %s srtt %s ms rttvar %.1f rto %d ms resends %d" % (
                        p.addr, p.member_id, "%.1f" % p.ll.srtt if p.ll.srtt is not None else "-",
                        p.ll.rttvar, p.ll.rto_ms(), p.ll.resends))
        pairs += self._session_msgs(now_ms)        # member left -> updated lists
        for p in list(self.peers.values()):
            if p.ll:
                pairs += self._flush(p, now_ms)
        return self._wire(pairs)


# ------------------------------------------------------------ UDP transport
def _send(sock, out, dest):
    try:
        sock.sendto(out, dest)
    except OSError as e:
        print("sendto %s: %s (ignored)" % (dest, e), flush=True)


def run_udp(port, verbose, outer_key, fb0, trace=False, host="0.0.0.0"):
    import socket
    import select
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if hasattr(socket, "SIO_UDP_CONNRESET"):
        # Windows: an ICMP port-unreachable from a peer that went away otherwise makes the
        # next recvfrom raise WinError 10054 and kills the relay (seen 2026-11-24).
        try:
            sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        except (OSError, ValueError):
            pass
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):     # r14: no drops during short stalls
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 4 << 20)
        except OSError:
            pass
    sock.bind((host, port))
    sock.setblocking(False)
    if sys.platform == "win32":
        # r14: 1 ms timer resolution so the 10 ms select timeout is not rounded up to 15.6 ms
        try:
            import ctypes
            ctypes.windll.winmm.timeBeginPeriod(1)
        except Exception as e:
            print("timeBeginPeriod failed: %s" % e, flush=True)

    def out_line(msg):                                   # r14: buffered; flushed every FLUSH_S
        sys.stdout.write(msg + "\n")

    relay = Relay(log=out_line if verbose else None, outer_key=outer_key, fb0=fb0,
                  trace=out_line if trace else None)
    print("kps_relay listening on udp %s:%d (outer key %d bytes)" % (host, port, len(outer_key)), flush=True)
    next_tick = time.perf_counter()
    next_flush = next_tick + FLUSH_S
    try:
        while True:
            r, _, _ = select.select([sock], [], [], max(0.0, next_tick - time.perf_counter()))
            if r:
                for _ in range(256):                     # r14: drain everything that is waiting
                    try:
                        data, addr = sock.recvfrom(0x10000)
                    except BlockingIOError:
                        break
                    except (ConnectionResetError, OSError) as e:
                        print("recvfrom: %s (ignored)" % e, flush=True)
                        continue
                    for dest, out in relay.handle(addr, data):
                        _send(sock, out, dest)
            now = time.perf_counter()
            if now >= next_tick:
                next_tick = now + TICK_MS / 1000.0
                for dest, out in relay.tick():
                    _send(sock, out, dest)
            if now >= next_flush:
                next_flush = now + FLUSH_S
                sys.stdout.flush()
    except KeyboardInterrupt:
        print("\nstopped")
    except SystemExit:
        pass


# -------------------------------------------------------- replay acceptance
def replay_captures(outer_key, fb0, verbose=True):
    """Feed all 36 real captures through handle(); print 4 nonces."""
    relay = Relay(log=None, outer_key=outer_key, fb0=fb0)
    ok = True
    by_attempt = {}
    for attempt, text in capture_test.CAPTURES.items():
        for idx, h in enumerate(text.split()):
            wire = bytes.fromhex(h)
            addr = (attempt, idx)
            replies = relay.handle(addr, wire, now_ms=0)
            if not replies or not relay.peers[addr].ready:
                ok = False
                if verbose:
                    print("%s %s REJECTED" % (attempt, h))
        first = bytes.fromhex(text.split()[0])
        inner, _ = kx_unwrap(first, outer_key, fb0)
        nonce = int.from_bytes(inner, "big")
        w = capture_test.inv_xorshift32(nonce)
        inv125 = pow(125, -1, 1 << 29)
        tA = ((w // 8) * inv125) & ((1 << 29) - 1) if w % 8 == 0 else None
        by_attempt[attempt] = tA
        if verbose:
            print("  attempt %s: nonce=%08X  tA mod 2^29=%s" % (attempt, nonce, tA))
    if verbose:
        print("--replay-captures:", "36/36 ACCEPTED" if ok else "FAILED")
    return ok, by_attempt


def main():
    global KX_KEY
    ap = argparse.ArgumentParser(description="PES2017 KPS relay (round 9 / T8)")
    ap.add_argument("--port", type=int, default=10010)
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--trace", action="store_true", help="print every decoded datagram (kps_decode)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--selftest", action="store_true",
                    help="two REAL game clients (Unicorn) through this relay; needs unicorn")
    ap.add_argument("--replay-captures", action="store_true")
    ap.add_argument("--outer-key", default=None,
                    help="hex outer key (default: proven 256-byte key)")
    ap.add_argument("--kx-key", default=KX_KEY.hex())
    ap.add_argument("--fb0", default="ea")
    args = ap.parse_args()
    KX_KEY = bytes.fromhex(args.kx_key.replace(" ", ""))
    outer = (bytes.fromhex(args.outer_key.replace(" ", "")) if args.outer_key
             else proven_outer_key())
    fb0 = int(args.fb0, 16) & 0xFF
    if args.replay_captures:
        ok, _ = replay_captures(outer, fb0)
        return 0 if ok else 1
    if args.selftest:
        import relay_selftest
        return 0 if relay_selftest.run(outer_key=outer) else 1
    run_udp(args.port, args.verbose, outer, fb0, trace=args.trace, host=args.host)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
