#!/usr/bin/env python3
"""Pure-Python relay for the game's lltcp layer (round-9 T3/T3q protocol).

No emulator code here: the module consumes/produces Secure datagram payloads.
Facts come from the emulated game (RELAY_SPEC.md has the ADDRs):

L1 plaintext: seq u32 BE, flags byte (0x80 reliable, 0x40 ext -> ext u32 + u8),
payload.  L2 payload is a LIST of elements
    [kind byte (kind<<4 | low)] [record]
record = [type<<4 | bodyflags&3] [id u32 BE] [body]
bodyflags 2 = body A: [count-1:u8] then per element
    u32 BE data seq, u16 BE (datalen-1), u8 datalen, data[datalen].
(This offsets below are relative to the start of body A.)

kind 0 = connection control (one flag byte).
  client 0x80 (SYN) -> relay 0x90 ONCE -> client state 4.
  state 4/5: only 0x08 (keep-alive request), 0x04 (response), 0x40 (close).
kind 1 = channel management ([flags][key]): 0x80 OPEN, 0x90 OPEN-ACK,
  0x40 CLOSE, 0x20 RESET.
kind >1 = session channel key.

Record id is a cumulative ACK of the OTHER side's data stream for that kind:
id = last received data seq + 1 (empty body = pure ack).  Outgoing body-A seqs
start at 0 and increment per kind.
"""
import struct

K_CONTROL = 0
K_MANAGE = 1

FLAG_RELIABLE = 0x80
FLAG_EXT = 0x40
TYPE_DATA = 0x5          # record type used by the game for lltcp data
BODY_A = 0x2


def l1_build(seq, flags, payload, ext=0, extb=0):
    if flags & FLAG_EXT:
        return struct.pack(">IBIB", seq & 0xFFFFFFFF, flags, ext & 0xFFFFFFFF, extb & 0xFF) + payload
    return struct.pack(">IB", seq & 0xFFFFFFFF, flags) + payload


def l1_parse(data):
    if len(data) < 5:
        return None
    seq, flags = struct.unpack_from(">IB", data, 0)
    off = 5
    ext = extb = 0
    if flags & FLAG_EXT:
        if len(data) < 10:
            return None
        ext = struct.unpack_from(">I", data, 5)[0]
        extb = data[9]
        off = 10
    return dict(seq=seq, flags=flags, ext=ext, extb=extb, payload=data[off:])


def body_a_build(elements, start_seq):
    """elements: list of DATA byte strings (no length byte); returns bytes."""
    out = bytes([len(elements) - 1])
    for i, data in enumerate(elements):
        out += struct.pack(">I", (start_seq + i) & 0xFFFFFFFF)
        out += struct.pack(">H", len(data))     # blob_len-1 == data_len
        out += bytes([len(data)]) + data
    return out


def body_a_build_multi(msgs, seq):
    """ONE body-A element whose blob carries several [u8 len][msg] messages."""
    blob = b"".join(bytes([len(m)]) + m for m in msgs)
    return bytes([0]) + struct.pack(">IH", seq & 0xFFFFFFFF, len(blob) - 1) + blob


def body_a_parse(body):
    """Returns (seqs, datas) or None.  `datas` excludes the length byte."""
    if not body:
        return [], []
    n = body[0] + 1
    p = 1
    seqs, datas = [], []
    for _ in range(n):
        if len(body) - p < 6:
            return None
        seq = struct.unpack_from(">I", body, p)[0]
        blob_len = struct.unpack_from(">H", body, p + 4)[0] + 1
        p += 6
        if len(body) - p < blob_len or blob_len < 1:
            return None
        blob = body[p:p + blob_len]
        p += blob_len
        # T5: a blob is a SEQUENCE of [u8 len][msg] messages (one element can carry
        # several, e.g. key-1 "02 80 06 02 20 06"); len 0 is rejected by the game.
        # 2026-11-24 (real game log): each MESSAGE has its own data seq; the element seq is
        # the seq of its first message (element #208 with 3 msgs = seqs 208,209,210; after an
        # ack of 209 the client resent "#209: msg2,msg3").
        q = 0; k = 0
        while q < len(blob):
            ml = blob[q]
            if ml == 0 or q + 1 + ml > len(blob):
                return None
            seqs.append(seq + k); k += 1
            datas.append(blob[q + 1:q + 1 + ml])
            q += 1 + ml
    return seqs, datas


def body_a_len(payload, p):
    """payload[p:] begins with a body-A body; return its total length or None."""
    if p >= len(payload):
        return 0
    n = payload[p] + 1
    q = p + 1
    for _ in range(n):
        if len(payload) - q < 6:
            return None
        blob_len = struct.unpack_from(">H", payload, q + 4)[0] + 1
        q += 6 + blob_len
        if q > len(payload):
            return None
    return q - p


def record_build(kind, rid, body=b"", recflags=BODY_A):
    return bytes([(kind & 0xF) << 4, (TYPE_DATA << 4) | (recflags & 3)]) + \
        struct.pack(">I", rid & 0xFFFFFFFF) + body


LAST_BODY_B = []      # (kind, raw body B) seen by l2_parse, drained by the relay for logging


def body_b_len(payload, p):
    """Body B (parser 0x4206518): [flags]; flags bit7 -> list1, bit6 -> list2; each list =
    [count-1] then count x ([u16 BE len-1][blob]).  Returns its length or None."""
    if p >= len(payload):
        return None
    flags = payload[p]; q = p + 1
    for bit in (0x80, 0x40):
        if flags & bit:
            if q >= len(payload):
                return None
            cnt = payload[q] + 1; q += 1
            for _ in range(cnt):
                if q + 2 > len(payload):
                    return None
                bl = struct.unpack_from(">H", payload, q)[0] + 1; q += 2 + bl
                if q > len(payload):
                    return None
    return q - p


def l2_parse(payload):
    """Returns list of (kind, low, rectype, recflags, rid, body)."""
    out = []
    p = 0
    while p + 6 <= len(payload):
        b0 = payload[p]
        kind, low = b0 >> 4, b0 & 0xF
        rb = payload[p + 1:p + 6]
        rt, rf = rb[0] >> 4, rb[0] & 3
        rid = struct.unpack_from(">I", rb, 1)[0]
        q = p + 6
        # Record flags are BITS (game parser 0x41FE93F): bit1 (2) = body A follows,
        # bit0 (1) = body B follows (after body A).  rf=3 = both (seen in a real match:
        # body A carried the client's next commands; earlier builds dropped them).
        body = b""
        if rf & BODY_A:
            n = body_a_len(payload, q)
            if n is None:
                break
            body = payload[q:q + n]
            q += n
        body_b = b""
        if rf & 1:
            n = body_b_len(payload, q)
            if n is None:
                break
            body_b = payload[q:q + n]
            q += n
        out.append((kind, low, rt, rf, rid, body))
        if body_b:
            LAST_BODY_B.append((kind, body_b))
        p = q
    return out


class KindState:
    def __init__(self):
        self.next_out_seq = 0
        self.last_rx_seq = -1
        self.outbox = []
        self.unacked = {}      # seq -> (data, first_sent_ms, count)
        self.released_info = []
        self.sent_any = False  # T5: sent at least one record on this kind
        self.rx_seen = False   # T8: received at least one record on this kind

    def ack(self, rid):
        released = []
        self.released_info = []          # r14: (first_sent_ms, send_count) for RTT samples
        for seq in list(self.unacked):
            d = self.unacked[seq][0]
            n = 1 if isinstance(d, (bytes, bytearray)) else len(d)   # multi-msg element
            if seq + n <= rid:
                released.append(seq)
                self.released_info.append(self.unacked[seq][1:])
                del self.unacked[seq]
        return released


class Peer:
    IDLE_US = 10_000_000
    RTO_US = 500_000          # r13 fixed timeout; r14 uses rto_ms() below instead
    # r14 adaptive resend timeout (RFC 6298 style, game-library floors: KCP 30 ms, ENet RTT+4var):
    RTO_INIT_MS = 300         # until the first RTT sample (r17: was 200)
    RTO_MIN_MS = 100          # r17: was 40; the game delays its acks ~25+ ms, 40 gave spurious resends
    RTO_MAX_MS = 1000
    RTO_BACKOFF = 1.5         # per resend of the same message (KCP-style, gentler than x2)
    RTO_CAP_MS = 2000

    def __init__(self, now_ms=0):
        self.now_ms = now_ms
        self.last_inbound_ms = now_ms
        self.seq = 0
        self.kinds = {}
        self.ctrl_state = 0
        self.syn_answered = False
        self.chan_status = {}
        self.app_in = []          # (kind, data)
        self.log = []
        self.opened = []                 # keys the client OPENed since the relay last looked
        self.last_ka_reply = -100000
        self.last_ka_send = -100000
        self.srtt = None                 # r14: smoothed RTT (ms) from acks of first sends
        self.rttvar = 0.0
        self.resends = 0

    def k(self, kind):
        if kind not in self.kinds:
            self.kinds[kind] = KindState()
        return self.kinds[kind]

    def on_inbound(self, now_ms, plain, only=None):
        """Feed one decrypted L1 plaintext datagram; return outgoing datagrams.

        `only` restricts which kinds are processed (used to observe client
        retransmits without acking them).
        """
        self.last_inbound_ms = now_ms
        self.now_ms = now_ms
        h = l1_parse(plain)
        if h is None:
            return []
        out = []
        for kind, low, rt, rf, rid, body in l2_parse(h["payload"]):
            if only is not None and kind not in only:
                continue
            ks = self.k(kind)
            ks.rx_seen = True          # T8: client has a handler for this kind
            if ks.unacked:
                ks.ack(rid)
                for first, count in ks.released_info:
                    if count == 0:               # Karn: never sample a resent message
                        self.rtt_sample(now_ms - first)
            seqs, datas = body_a_parse(body) if (rf & BODY_A) and body else ([], [])
            new = [(s, d) for s, d in zip(seqs, datas) if s > ks.last_rx_seq]
            for s in seqs:
                if s > ks.last_rx_seq:
                    ks.last_rx_seq = s
            replies_before = len(out)
            if kind == K_CONTROL:
                flags = b"".join(d for _s, d in new)
                if 0x80 in flags and not self.syn_answered:
                    out.append(self.make(K_CONTROL, control=0x90))
                    self.syn_answered = True
                    self.ctrl_state = 4
                    self.log.append("key0 SYN answered once -> 0x90")
                elif 0x08 in flags:
                    out.append(self.make(K_CONTROL, control=0x04))
                    self.last_ka_reply = now_ms
                    self.log.append("keepalive request -> 0x04")
                elif 0x04 in flags:
                    self.log.append("keepalive response 0x04 at %dms" % now_ms)
            elif kind == K_MANAGE:
                acks = []
                for _s, msg in new:
                    if len(msg) >= 2 and msg[0] & 0x80 and not msg[0] & 0x10:
                        key = msg[1]
                        self.chan_status[key] = 2
                        self.opened.append(key)
                        acks.append(bytes([0x90, key]))
                        self.log.append("key1 OPEN %d -> OPEN-ACK" % key)
                for _s, msg in new:
                    if len(msg) >= 2 and msg[0] in (0x40, 0x20):
                        # client CLOSE/RESET of a key: not exercised by the game in our tests;
                        # record it so the relay log shows it (no state change yet)
                        self.log.append("key1 %s %d from client" % ("CLOSE" if msg[0] == 0x40 else "RESET", msg[1]))
                if acks:
                    # T8: answer every OPEN of one client element in ONE element (one data seq,
                    # several [len][msg]); separate datagrams broke the 2nd channel (client
                    # closed it and re-opened -> RESET 20 k).
                    out.append(self.make(K_MANAGE, data=acks if len(acks) > 1 else acks[0]))
            else:
                for s, data in new:
                    self.app_in.append((kind, data))
            # T5: the client does not send data on a kind until it has received
            # ANY record from us on that kind.  Its first record on kind k (sent
            # once its handler exists, the tick after OPEN-ACK) is our cue: answer
            # with a pure ack if we have sent nothing on k yet.
            if kind > K_MANAGE and not ks.sent_any and not new:
                out.append(self.make(kind))
                self.log.append("first record on kind %d -> pure ack" % kind)
            # T3r: every new client data element is acked on its kind.  A reply
            # on the same kind already carries id = last seq + 1 (piggyback);
            # otherwise send a pure ack, or the client resends every RTO forever.
            if new and not any(o[5] >> 4 == kind for o in out[replies_before:]):
                out.append(self.make(kind))
        return out

    def rtt_sample(self, r):
        r = max(0.0, float(r))
        if self.srtt is None:
            self.srtt, self.rttvar = r, r / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - r)
            self.srtt = 0.875 * self.srtt + 0.125 * r

    def rto_ms(self, count=0):
        if self.srtt is None:
            base = self.RTO_INIT_MS
        else:
            base = min(self.RTO_MAX_MS, max(self.RTO_MIN_MS, self.srtt + 4 * self.rttvar))
        return min(self.RTO_CAP_MS, base * self.RTO_BACKOFF ** count)

    def keepalive(self):
        """Relay-driven keep-alive request (key 0, 0x08); client answers 0x04."""
        self.last_ka_send = self.now_ms
        return self.make(K_CONTROL, control=0x08)

    def make(self, kind, rid=None, body=None, data=None, control=None, key=None, resend_seq=None):
        """Build one outgoing L1 datagram (reliable)."""
        ks = self.k(kind)
        if rid is None:
            rid = ks.last_rx_seq + 1 if ks.last_rx_seq >= 0 else 0
        if control is not None:
            # T3r: control messages are ordinary reliable data on their kind.
            # They MUST use (and advance) the per-kind data seq: a second
            # message with seq 0 is a duplicate and the client drops it.
            data = bytes([control]) if kind == K_CONTROL else bytes([control, key or 0])
        if data is not None and resend_seq is not None:
            body = body_a_build([data], resend_seq) if isinstance(data, (bytes, bytearray)) \
                else body_a_build_multi(data, resend_seq)    # T3r: resend keeps its seq
            rectype, recflags = TYPE_DATA, BODY_A
        elif data is not None:
            body = body_a_build([data], ks.next_out_seq) if isinstance(data, (bytes, bytearray)) \
                else body_a_build_multi(data, ks.next_out_seq)
            ks.unacked[ks.next_out_seq] = (data, self.now_ms, 0)
            ks.next_out_seq += 1 if isinstance(data, (bytes, bytearray)) else len(data)
            rectype, recflags = TYPE_DATA, BODY_A
        else:
            if body is None:
                body = b""
            # A pure ACK carries no body; the record type mirrors the kind
            # (the client's own ACKs use type=kind, flags=0 -- e.g. 0x50 0x50
            # for kind 5).  A BODY_A flag with an empty body is rejected by the
            # game's record parser and makes it tear the connection down.
            rectype, recflags = (kind if not body else TYPE_DATA), \
                (0 if not body else BODY_A)
        self.seq += 1
        ks.sent_any = True
        return l1_build(self.seq, FLAG_RELIABLE,
                        bytes([(kind & 0xF) << 4, ((rectype & 0xF) << 4) | recflags]) +
                        struct.pack(">I", rid & 0xFFFFFFFF) + body)

    def send(self, kind, data):
        return self.make(kind, data=data)

    def tick(self, now_ms):
        """Advance time; return (resends, dropped)."""
        self.now_ms = now_ms
        out = []
        if (now_ms - self.last_inbound_ms) * 1000 >= self.IDLE_US:
            self.log.append("peer drop at %dms" % now_ms)
            return out, True
        for kind, ks in self.kinds.items():
            for seq, (data, first, count) in list(ks.unacked.items()):
                if now_ms - first >= self.rto_ms(count):
                    out.append(self.make(kind, data=data, resend_seq=seq))
                    ks.unacked[seq] = (data, now_ms, count + 1)
                    self.resends += 1
                    self.log.append("resend kind=%d seq=%d try=%d at %dms (srtt %s rto %d)" % (
                        kind, seq, count + 1, now_ms,
                        "%.1f" % self.srtt if self.srtt is not None else "-", self.rto_ms(count + 1)))
        return out, False


# ---------------------------------------------------------------- T4 session --
K_SESSION = 5          # session control channel key (0x41B0BF0 returns 5)


def session_body(own_id, relay_id=0, members=()):
    """Session membership message sent on key 5 (parser 0x41B17D3 -> 0x41B16DB).

    Every byte is one element: bit7 = not self, bit6 = host/relay, low 5 bits = id (0..31).
      own id      : id            (bit7=0)        -> [core+0x30]=1, [core+0x31]=id
      relay/host  : 0xC0 | id                     -> [core+0x90]=1, [core+0x91]=id
      other member: 0x80 | id                     -> member map [core+0x94]
    Both own and relay elements are required, else 0x41A9B47 returns 0 and the client
    disconnects (0x41AB038, [core+4]=5).  With both, the core tick sets state 3 (041AB931).
    """
    for i in (own_id, relay_id, *members):
        if not 0 <= i <= 31:
            raise ValueError("session ids are 5 bits (0..31)")
    return bytes([0xC0 | relay_id, own_id] + [0x80 | m for m in members])


# ------------------------------------------------------- T7 member addressing --
# Channels opened with mode 1 (core vtable +0x20 value) carry a 2-byte big-endian header
# (writer 0x41B0E83, reader 0x41B128B):
#   0x8000 | to<<9    "to" present   (client -> relay)
#   0x4000 | from<<4  "from" present (relay -> client; the receiver 0x41AB61C requires
#                     to absent and from present, and returns `from` to the game)
# Modes 2/3 carry the raw payload (core send 0x41AB39E); mode 0 raw, own target only.

def member_hdr_parse(b):
    h = (b[0] << 8) | b[1]
    to = (h >> 9) & 0x1F if h & 0x8000 else None
    frm = (h >> 4) & 0x1F if h & 0x4000 else None
    return to, frm, b[2:]


def member_hdr_build(frm=None, to=None):
    h = 0
    if to is not None:
        h |= 0x8000 | (to & 0x1F) << 9
    if frm is not None:
        h |= 0x4000 | (frm & 0x1F) << 4
    return bytes([h >> 8, h & 0xFF])


def route_member_msg(sender_id, msg):
    """Relay rule for a mode-1 channel message from `sender_id`:
    returns (target_id, rewritten bytes) or (None, None) if it has no target."""
    to, _frm, payload = member_hdr_parse(msg)
    if to is None:
        return None, None
    return to, member_hdr_build(frm=sender_id) + payload
