//! Port of relay/kps_lltcp.py: L1/L2 framing and the per-peer reliable layer.
//! Keep every behaviour identical to the Python (diff-tested by tests/diff_relay.py).
use std::collections::{BTreeMap, HashMap};

pub const K_CONTROL: u8 = 0;
pub const K_MANAGE: u8 = 1;
pub const K_SESSION: u8 = 5;
pub const FLAG_RELIABLE: u8 = 0x80;
pub const FLAG_EXT: u8 = 0x40;
pub const TYPE_DATA: u8 = 0x5;
pub const BODY_A: u8 = 0x2;

fn be32(b: &[u8], p: usize) -> u32 {
    u32::from_be_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]])
}
fn be16(b: &[u8], p: usize) -> usize {
    u16::from_be_bytes([b[p], b[p + 1]]) as usize
}

pub fn l1_build(seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 5);
    v.extend_from_slice(&seq.to_be_bytes());
    v.push(flags);
    v.extend_from_slice(payload);
    v
}

/// (seq, flags, payload offset)
pub fn l1_parse(d: &[u8]) -> Option<(u32, u8, usize)> {
    if d.len() < 5 {
        return None;
    }
    let flags = d[4];
    if flags & FLAG_EXT != 0 {
        if d.len() < 10 {
            return None;
        }
        return Some((be32(d, 0), flags, 10));
    }
    Some((be32(d, 0), flags, 5))
}

/// Outgoing reliable data: one message, or several in one element (multi).
#[derive(Clone, Debug)]
pub enum Data {
    One(Vec<u8>),
    Multi(Vec<Vec<u8>>),
}

impl Data {
    fn count(&self) -> i64 {
        match self {
            Data::One(_) => 1,
            Data::Multi(v) => v.len() as i64,
        }
    }
}

/// None when a message is longer than 255 bytes (the [u8 len] cannot hold it).
fn body_a_build(data: &Data, seq: i64) -> Option<Vec<u8>> {
    let mut out = vec![0u8];
    out.extend_from_slice(&(seq as u32).to_be_bytes());
    match data {
        Data::One(d) => {
            if d.len() > 255 {
                return None;
            }
            out.extend_from_slice(&(d.len() as u16).to_be_bytes());
            out.push(d.len() as u8);
            out.extend_from_slice(d);
        }
        Data::Multi(ms) => {
            let mut blob = Vec::new();
            for m in ms {
                if m.len() > 255 {
                    return None;
                }
                blob.push(m.len() as u8);
                blob.extend_from_slice(m);
            }
            out.extend_from_slice(&((blob.len() - 1) as u16).to_be_bytes());
            out.extend_from_slice(&blob);
        }
    }
    Some(out)
}

/// (seqs, datas) of a body A, or None when malformed.
pub fn body_a_parse(body: &[u8]) -> Option<(Vec<i64>, Vec<Vec<u8>>)> {
    let mut seqs = Vec::new();
    let mut datas = Vec::new();
    if body.is_empty() {
        return Some((seqs, datas));
    }
    let n = body[0] as usize + 1;
    let mut p = 1;
    for _ in 0..n {
        if body.len() < p + 6 {
            return None;
        }
        let seq = be32(body, p) as i64;
        let blob_len = be16(body, p + 4) + 1;
        p += 6;
        if body.len() - p < blob_len {
            return None;
        }
        let blob = &body[p..p + blob_len];
        p += blob_len;
        let mut q = 0;
        let mut k = 0;
        while q < blob.len() {
            let ml = blob[q] as usize;
            if ml == 0 || q + 1 + ml > blob.len() {
                return None;
            }
            seqs.push(seq + k);
            k += 1;
            datas.push(blob[q + 1..q + 1 + ml].to_vec());
            q += 1 + ml;
        }
    }
    Some((seqs, datas))
}

fn body_a_len(pl: &[u8], p: usize) -> Option<usize> {
    if p >= pl.len() {
        return Some(0);
    }
    let n = pl[p] as usize + 1;
    let mut q = p + 1;
    for _ in 0..n {
        if pl.len() < q + 6 {
            return None;
        }
        let blob_len = be16(pl, q + 4) + 1;
        q += 6 + blob_len;
        if q > pl.len() {
            return None;
        }
    }
    Some(q - p)
}

fn body_b_len(pl: &[u8], p: usize) -> Option<usize> {
    if p >= pl.len() {
        return None;
    }
    let flags = pl[p];
    let mut q = p + 1;
    for bit in [0x80u8, 0x40] {
        if flags & bit != 0 {
            if q >= pl.len() {
                return None;
            }
            let cnt = pl[q] as usize + 1;
            q += 1;
            for _ in 0..cnt {
                if q + 2 > pl.len() {
                    return None;
                }
                let bl = be16(pl, q) + 1;
                q += 2 + bl;
                if q > pl.len() {
                    return None;
                }
            }
        }
    }
    Some(q - p)
}

pub struct Record {
    pub kind: u8,
    pub rf: u8,
    pub rid: u32,
    pub body: Vec<u8>,
}

/// L2 records; body-B blobs are appended to `body_b` (kind, bytes) for logging.
pub fn l2_parse(pl: &[u8], body_b: &mut Vec<(u8, Vec<u8>)>) -> Vec<Record> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 6 <= pl.len() {
        let kind = pl[p] >> 4;
        let rf = pl[p + 1] & 3;
        let rid = be32(pl, p + 2);
        let mut q = p + 6;
        let mut body = Vec::new();
        if rf & BODY_A != 0 {
            match body_a_len(pl, q) {
                None => break,
                Some(n) => {
                    body = pl[q..q + n].to_vec();
                    q += n;
                }
            }
        }
        let mut bb: &[u8] = &[];
        if rf & 1 != 0 {
            match body_b_len(pl, q) {
                None => break,
                Some(n) => {
                    bb = &pl[q..q + n];
                    q += n;
                }
            }
        }
        out.push(Record { kind, rf, rid, body });
        if !bb.is_empty() {
            body_b.push((kind, bb.to_vec()));
        }
        p = q;
    }
    out
}

pub struct KindState {
    pub next_out_seq: i64,
    pub last_rx_seq: i64,
    /// seq -> (data, first_sent_ms, count); seqs only grow, so BTreeMap order = insertion order
    pub unacked: BTreeMap<i64, (Data, i64, u32)>,
    pub sent_any: bool,
    pub rx_seen: bool,
}

impl KindState {
    fn new() -> KindState {
        KindState { next_out_seq: 0, last_rx_seq: -1, unacked: BTreeMap::new(), sent_any: false, rx_seen: false }
    }
    /// Release everything below rid; returns (first_sent_ms, count) of each released message.
    fn ack(&mut self, rid: i64) -> Vec<(i64, u32)> {
        let mut info = Vec::new();
        let keys: Vec<i64> = self.unacked.keys().copied().collect();
        for seq in keys {
            let (d, first, count) = &self.unacked[&seq];
            if seq + d.count() <= rid {
                info.push((*first, *count));
                self.unacked.remove(&seq);
            }
        }
        info
    }
}

pub struct LlPeer {
    pub now_ms: i64,
    pub last_inbound_ms: i64,
    pub seq: u32,
    kinds: HashMap<u8, KindState>,
    kind_order: Vec<u8>,
    pub syn_answered: bool,
    pub chan_status: HashMap<u8, u8>,
    pub app_in: Vec<(u8, Vec<u8>)>,
    pub log: Vec<String>,
    pub opened: Vec<u8>,
    pub srtt: Option<f64>,
    pub rttvar: f64,
    pub resends: u64,
    pub body_b: Vec<(u8, Vec<u8>)>,
}

pub const IDLE_MS: i64 = 10_000;
const RTO_INIT_MS: f64 = 300.0;
const RTO_MIN_MS: f64 = 100.0;
const RTO_MAX_MS: f64 = 1000.0;
const RTO_BACKOFF: f64 = 1.5;
const RTO_CAP_MS: f64 = 2000.0;

pub fn fmt_srtt(s: Option<f64>) -> String {
    match s {
        Some(v) => format!("{:.1}", v),
        None => "-".into(),
    }
}

impl LlPeer {
    pub fn new(now_ms: i64) -> LlPeer {
        LlPeer {
            now_ms,
            last_inbound_ms: now_ms,
            seq: 0,
            kinds: HashMap::new(),
            kind_order: Vec::new(),
            syn_answered: false,
            chan_status: HashMap::new(),
            app_in: Vec::new(),
            log: Vec::new(),
            opened: Vec::new(),
            srtt: None,
            rttvar: 0.0,
            resends: 0,
            body_b: Vec::new(),
        }
    }

    /// Like Python's k(): creates the kind state (insertion order matters for resends).
    pub fn k(&mut self, kind: u8) -> &mut KindState {
        if !self.kinds.contains_key(&kind) {
            self.kinds.insert(kind, KindState::new());
            self.kind_order.push(kind);
        }
        self.kinds.get_mut(&kind).unwrap()
    }

    pub fn on_inbound(&mut self, now_ms: i64, plain: &[u8]) -> Vec<Vec<u8>> {
        self.last_inbound_ms = now_ms;
        self.now_ms = now_ms;
        let off = match l1_parse(plain) {
            None => return Vec::new(),
            Some((_, _, off)) => off,
        };
        let mut out: Vec<Vec<u8>> = Vec::new();
        let recs = l2_parse(&plain[off..], &mut self.body_b);
        for r in recs {
            let kind = r.kind;
            let mut released = Vec::new();
            {
                let ks = self.k(kind);
                ks.rx_seen = true;
                if !ks.unacked.is_empty() {
                    released = ks.ack(r.rid as i64);
                }
            }
            for (first, count) in released {
                if count == 0 {
                    self.rtt_sample((now_ms - first) as f64);
                }
            }
            let (seqs, datas) = if r.rf & BODY_A != 0 && !r.body.is_empty() {
                body_a_parse(&r.body).unwrap_or_default()
            } else {
                (Vec::new(), Vec::new())
            };
            let (new, sent_any) = {
                let ks = self.k(kind);
                let last = ks.last_rx_seq;
                let new: Vec<(i64, Vec<u8>)> =
                    seqs.iter().zip(datas.iter()).filter(|(s, _)| **s > last).map(|(s, d)| (*s, d.clone())).collect();
                for &s in &seqs {
                    if s > ks.last_rx_seq {
                        ks.last_rx_seq = s;
                    }
                }
                (new, ks.sent_any)
            };
            let replies_before = out.len();
            if kind == K_CONTROL {
                let flags: Vec<u8> = new.iter().flat_map(|(_, d)| d.iter().copied()).collect();
                if flags.contains(&0x80) && !self.syn_answered {
                    let m = self.make_control(K_CONTROL, 0x90);
                    out.push(m);
                    self.syn_answered = true;
                    self.log.push("key0 SYN answered once -> 0x90".into());
                } else if flags.contains(&0x08) {
                    let m = self.make_control(K_CONTROL, 0x04);
                    out.push(m);
                    self.log.push("keepalive request -> 0x04".into());
                } else if flags.contains(&0x04) {
                    self.log.push(format!("keepalive response 0x04 at {}ms", now_ms));
                }
            } else if kind == K_MANAGE {
                let mut acks: Vec<Vec<u8>> = Vec::new();
                for (_, msg) in &new {
                    if msg.len() >= 2 && msg[0] & 0x80 != 0 && msg[0] & 0x10 == 0 {
                        let key = msg[1];
                        self.chan_status.insert(key, 2);
                        self.opened.push(key);
                        acks.push(vec![0x90, key]);
                        self.log.push(format!("key1 OPEN {} -> OPEN-ACK", key));
                    }
                }
                for (_, msg) in &new {
                    if msg.len() >= 2 && (msg[0] == 0x40 || msg[0] == 0x20) {
                        self.log.push(format!(
                            "key1 {} {} from client",
                            if msg[0] == 0x40 { "CLOSE" } else { "RESET" },
                            msg[1]
                        ));
                    }
                }
                if !acks.is_empty() {
                    let d = if acks.len() > 1 { Data::Multi(acks) } else { Data::One(acks.pop().unwrap()) };
                    if let Some(m) = self.make_data(K_MANAGE, d, None) {
                        out.push(m);
                    }
                }
            } else {
                for (_, d) in &new {
                    self.app_in.push((kind, d.clone()));
                }
            }
            if kind > K_MANAGE && !sent_any && new.is_empty() {
                let m = self.make_ack(kind);
                out.push(m);
                self.log.push(format!("first record on kind {} -> pure ack", kind));
            }
            if !new.is_empty() && !out[replies_before..].iter().any(|o| o.len() > 5 && o[5] >> 4 == kind) {
                let m = self.make_ack(kind);
                out.push(m);
            }
        }
        out
    }

    pub fn rtt_sample(&mut self, r: f64) {
        let r = r.max(0.0);
        match self.srtt {
            None => {
                self.srtt = Some(r);
                self.rttvar = r / 2.0;
            }
            Some(s) => {
                self.rttvar = 0.75 * self.rttvar + 0.25 * (s - r).abs();
                self.srtt = Some(0.875 * s + 0.125 * r);
            }
        }
    }

    pub fn rto_ms(&self, count: u32) -> f64 {
        let base = match self.srtt {
            None => RTO_INIT_MS,
            Some(s) => RTO_MAX_MS.min(RTO_MIN_MS.max(s + 4.0 * self.rttvar)),
        };
        RTO_CAP_MS.min(base * RTO_BACKOFF.powi(count as i32))
    }

    pub fn keepalive(&mut self) -> Vec<u8> {
        self.make_control(K_CONTROL, 0x08)
    }

    fn default_rid(&mut self, kind: u8) -> u32 {
        let ks = self.k(kind);
        (if ks.last_rx_seq >= 0 { ks.last_rx_seq + 1 } else { 0 }) as u32
    }

    fn wrap(&mut self, kind: u8, rectype: u8, recflags: u8, rid: u32, body: &[u8]) -> Vec<u8> {
        self.seq = self.seq.wrapping_add(1);
        self.k(kind).sent_any = true;
        let mut pl = Vec::with_capacity(body.len() + 6);
        pl.push((kind & 0xF) << 4);
        pl.push(((rectype & 0xF) << 4) | recflags);
        pl.extend_from_slice(&rid.to_be_bytes());
        pl.extend_from_slice(body);
        l1_build(self.seq, FLAG_RELIABLE, &pl)
    }

    fn make_control(&mut self, kind: u8, control: u8) -> Vec<u8> {
        let d = if kind == K_CONTROL { vec![control] } else { vec![control, 0] };
        self.make_data(kind, Data::One(d), None).unwrap()
    }

    /// Pure ack (no body): record type mirrors the kind, flags 0.
    pub fn make_ack(&mut self, kind: u8) -> Vec<u8> {
        let rid = self.default_rid(kind);
        self.wrap(kind, kind, 0, rid, &[])
    }

    /// Reliable data (new, or a resend keeping its seq).  None if a message is > 255 bytes.
    pub fn make_data(&mut self, kind: u8, data: Data, resend_seq: Option<i64>) -> Option<Vec<u8>> {
        let rid = self.default_rid(kind);
        let now = self.now_ms;
        let body = match resend_seq {
            Some(s) => body_a_build(&data, s)?,
            None => {
                let ks = self.k(kind);
                let b = body_a_build(&data, ks.next_out_seq)?;
                let n = data.count();
                ks.unacked.insert(ks.next_out_seq, (data, now, 0));
                ks.next_out_seq += n;
                b
            }
        };
        Some(self.wrap(kind, TYPE_DATA, BODY_A, rid, &body))
    }

    pub fn send(&mut self, kind: u8, data: Vec<u8>) -> Option<Vec<u8>> {
        self.make_data(kind, Data::One(data), None)
    }

    /// Advance time; (resends, dropped).
    pub fn tick(&mut self, now_ms: i64) -> (Vec<Vec<u8>>, bool) {
        self.now_ms = now_ms;
        let mut out = Vec::new();
        if now_ms - self.last_inbound_ms >= IDLE_MS {
            self.log.push(format!("peer drop at {}ms", now_ms));
            return (out, true);
        }
        let order = self.kind_order.clone();
        for kind in order {
            let items: Vec<(i64, Data, i64, u32)> =
                self.kinds[&kind].unacked.iter().map(|(s, (d, f, c))| (*s, d.clone(), *f, *c)).collect();
            for (seq, data, first, count) in items {
                if (now_ms - first) as f64 >= self.rto_ms(count) {
                    if let Some(m) = self.make_data(kind, data.clone(), Some(seq)) {
                        out.push(m);
                    }
                    self.kinds.get_mut(&kind).unwrap().unacked.insert(seq, (data, now_ms, count + 1));
                    self.resends += 1;
                    let line = format!(
                        "resend kind={} seq={} try={} at {}ms (srtt {} rto {})",
                        kind,
                        seq,
                        count + 1,
                        now_ms,
                        fmt_srtt(self.srtt),
                        self.rto_ms(count + 1) as i64
                    );
                    self.log.push(line);
                }
            }
        }
        (out, false)
    }
}

/// Session membership message on key 5 (parser 0x41B17D3).
pub fn session_body(own_id: u8, relay_id: u8, members: &[u8]) -> Vec<u8> {
    let mut v = vec![0xC0 | relay_id, own_id];
    v.extend(members.iter().map(|m| 0x80 | m));
    v
}

/// (to, from, payload offset 2)
pub fn member_hdr_parse(b: &[u8]) -> (Option<u8>, Option<u8>) {
    let h = ((b[0] as u16) << 8) | b[1] as u16;
    let to = if h & 0x8000 != 0 { Some(((h >> 9) & 0x1F) as u8) } else { None };
    let frm = if h & 0x4000 != 0 { Some(((h >> 4) & 0x1F) as u8) } else { None };
    (to, frm)
}

pub fn member_hdr_from(frm: u8) -> [u8; 2] {
    let h: u16 = 0x4000 | ((frm as u16 & 0x1F) << 4);
    [(h >> 8) as u8, (h & 0xFF) as u8]
}
