//! Port of relay/kps_relay.py (Relay + Peer).  Addresses are opaque strings ("ip:port");
//! peers keep insertion order like the Python dict.
use crate::lltcp::{self as ll, LlPeer};
use crate::secure::{self as sec, KsCache};
use std::collections::{HashSet, VecDeque};

pub const RELAY_ID: u8 = 0;
pub const KEEPALIVE_MS: i64 = 5000;
pub const STATS_MS: i64 = 30000;
pub const COMPRESS_MIN: usize = 64;
pub const MAX_PENDING: usize = 256;

pub struct Peer {
    pub addr: String,
    clock: u32,
    key: Vec<u8>,
    pub ready: bool,
    unknown: u32,
    pub member_id: Option<u8>,
    session_sent: bool,
    session_list: Option<Vec<u8>>,
    pub ll: Option<LlPeer>,
    last_ka: i64,
    pending: Vec<(u8, VecDeque<Vec<u8>>)>,
    ds_hdr: Vec<u8>,
    ds_need: usize,
    ds_records: u32,
    created_ms: i64,
}

impl Peer {
    fn new(addr: &str, clock: u32, now: i64) -> Peer {
        Peer {
            addr: addr.to_string(),
            clock,
            key: Vec::new(),
            ready: false,
            unknown: 0,
            member_id: None,
            session_sent: false,
            session_list: None,
            ll: None,
            last_ka: 0,
            pending: Vec::new(),
            ds_hdr: Vec::new(),
            ds_need: 0,
            ds_records: 0,
            created_ms: now,
        }
    }
    fn ds_reset(&mut self) {
        self.ds_hdr.clear();
        self.ds_need = 0;
        self.ds_records = 0;
    }
    fn chan_ready(&mut self, kind: u8) -> bool {
        let ll = self.ll.as_mut().unwrap();
        ll.chan_status.get(&kind) == Some(&2) && ll.k(kind).rx_seen
    }
}

/// Python formats addresses as tuples: ('1.2.3.4', 5678)
pub fn pyaddr(a: &str) -> String {
    match a.rsplit_once(':') {
        Some((ip, port)) => format!("('{}', {})", ip, port),
        None => a.to_string(),
    }
}

pub struct Relay {
    pub peers: Vec<Peer>,
    pub log: Option<Box<dyn FnMut(String)>>,
    clock_base: u32,
    outer_key: Vec<u8>,
    fb0: u8,
    pub ks: KsCache,
    pub routed: u64,
    pub broadcast: u64,
    pub dropped: u64,
    pub resends: u64,
    pub ll_drops: u64,
    addressed_kinds: HashSet<u8>,
    plain_kinds: HashSet<u8>,
    raw_kinds: HashSet<u8>,
    server_only_kinds: HashSet<u8>,
    hexlog: HashSet<u8>,
    last_stats: i64,
}

const DS_KIND: u8 = 10;
const CMD_KIND: u8 = 9;

impl Relay {
    pub fn new(outer_key: Vec<u8>, fb0: u8, log: Option<Box<dyn FnMut(String)>>) -> Relay {
        Relay {
            peers: Vec::new(),
            log,
            clock_base: 0x0050_0000,
            outer_key,
            fb0,
            ks: KsCache::default(),
            routed: 0,
            broadcast: 0,
            dropped: 0,
            resends: 0,
            ll_drops: 0,
            addressed_kinds: [14].into_iter().collect(),
            plain_kinds: [10, 12, 15].into_iter().collect(),
            raw_kinds: [9, 11, 13].into_iter().collect(),
            server_only_kinds: [11].into_iter().collect(),
            hexlog: [9, 10, 11, 12, 13].into_iter().collect(),
            last_stats: 0,
        }
    }

    fn lg(&mut self, s: String) {
        if let Some(f) = self.log.as_mut() {
            f(s);
        }
    }

    fn idx(&self, addr: &str) -> Option<usize> {
        self.peers.iter().position(|p| p.addr == addr)
    }

    /// member id -> peer index, in peer order (Python dict built from peers)
    fn members(&self) -> Vec<(u8, usize)> {
        let mut v: Vec<(u8, usize)> = Vec::new();
        for (i, p) in self.peers.iter().enumerate() {
            if let Some(m) = p.member_id {
                if let Some(e) = v.iter_mut().find(|e| e.0 == m) {
                    e.1 = i;
                } else {
                    v.push((m, i));
                }
            }
        }
        v
    }

    fn new_member_id(&self) -> Option<u8> {
        let used: HashSet<u8> = self.members().iter().map(|e| e.0).collect();
        (1..32).find(|i| !used.contains(i))
    }

    fn session_msgs(&mut self, now_ms: i64) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        for i in 0..self.peers.len() {
            let want = {
                let p = &mut self.peers[i];
                match p.ll.as_mut() {
                    Some(l) if !p.session_sent && l.chan_status.get(&ll::K_SESSION) == Some(&2) => {
                        l.k(ll::K_SESSION).rx_seen
                    }
                    _ => false,
                }
            };
            if want {
                match self.new_member_id() {
                    None => {
                        let a = pyaddr(&self.peers[i].addr);
                        self.lg(format!("[{}] session refused: 31 members already", a));
                        continue;
                    }
                    Some(mid) => {
                        let p = &mut self.peers[i];
                        p.member_id = Some(mid);
                        p.session_sent = true;
                        p.session_list = None;
                    }
                }
            }
        }
        let live: Vec<(u8, usize)> = self.members().into_iter().filter(|(_, i)| self.peers[*i].session_sent).collect();
        for &(mid, i) in &live {
            let mut others: Vec<u8> = live.iter().map(|e| e.0).filter(|m| *m != mid).collect();
            others.sort();
            if self.peers[i].session_list.as_ref() != Some(&others) {
                self.peers[i].session_list = Some(others.clone());
                // (own_id, relay_id) in the order kps_relay.py passes them: c0|player, 00
                let body = ll::session_body(RELAY_ID, mid, &others);
                let l = self.peers[i].ll.as_mut().unwrap();
                l.now_ms = now_ms;
                let m = l.send(ll::K_SESSION, body.clone()).unwrap();
                out.push((i, m));
                let a = pyaddr(&self.peers[i].addr);
                self.lg(format!(
                    "[{}] session player={} server={} members={} body={}",
                    a,
                    mid,
                    RELAY_ID,
                    pylist(&others),
                    sec::hex(&body)
                ));
            }
        }
        out
    }

    fn datasync(&mut self, src: usize, data: &[u8]) {
        let mut q = 0;
        while q < data.len() {
            let p = &mut self.peers[src];
            if p.ds_need == 0 {
                let take = (4 - p.ds_hdr.len()).min(data.len() - q);
                p.ds_hdr.extend_from_slice(&data[q..q + take]);
                q += take;
                if p.ds_hdr.len() == 4 {
                    let size = u32::from_le_bytes([p.ds_hdr[0], p.ds_hdr[1], p.ds_hdr[2], p.ds_hdr[3]]) as usize;
                    p.ds_hdr.clear();
                    p.ds_need = size.saturating_sub(4);
                    p.ds_records += 1;
                    let (a, n) = (pyaddr(&p.addr), p.ds_records);
                    self.lg(format!("[{}] datasync record #{} starts, size {}", a, n, size));
                }
            } else {
                let take = p.ds_need.min(data.len() - q);
                p.ds_need -= take;
                q += take;
            }
        }
        // ds_relay_records is False in the Python relay: nothing more to do.
    }

    fn route(&mut self, src: usize, kind: u8, data: &[u8]) {
        let mem = self.members();
        let src_addr = pyaddr(&self.peers[src].addr);
        let src_mid = self.peers[src].member_id;
        if kind == DS_KIND {
            self.datasync(src, data);
        }
        if self.hexlog.contains(&kind) {
            let h = sec::hex(&data[..data.len().min(64)]);
            self.lg(format!("[{}] kind {} DATA {} B: {}", src_addr, kind, data.len(), h));
        }
        if kind == CMD_KIND {
            if let Some(m) = src_mid {
                let mut wrapped = vec![(m & 0x1F) << 3];
                wrapped.extend_from_slice(data);
                for &(_, d) in &mem {
                    self.queue(d, kind, wrapped.clone());
                }
                self.broadcast += 1;
                return;
            }
        }
        if self.server_only_kinds.contains(&kind) {
            self.lg(format!("[{}] kind {} to server ({} B): consumed", src_addr, kind, data.len()));
            return;
        }
        if self.raw_kinds.contains(&kind) {
            let mut n = 0;
            for &(_, d) in &mem {
                if d != src {
                    self.queue(d, kind, data.to_vec());
                    n += 1;
                }
            }
            if n > 0 {
                self.broadcast += 1
            } else {
                self.dropped += 1
            }
            self.lg(format!("[{}] kind {} raw broadcast to {} member(s) ({} B)", src_addr, kind, n, data.len()));
            return;
        }
        let (to, frm) = if data.len() >= 2 { ll::member_hdr_parse(data) } else { (None, None) };
        let hdr_ok = data.len() >= 2 && to.is_some() && frm.is_none() && (data[1] & 0x0F) == 0;
        if !self.plain_kinds.contains(&kind) && !self.addressed_kinds.contains(&kind) && !hdr_ok {
            self.plain_kinds.insert(kind);
            self.lg(format!("[{}] kind {} learned as PLAIN (msg without member header)", src_addr, kind));
        }
        if !self.plain_kinds.contains(&kind) && hdr_ok {
            let to = to.unwrap();
            let payload = &data[2..];
            let dst = mem.iter().find(|e| e.0 == to).map(|e| e.1);
            match dst {
                Some(d) if Some(to) != src_mid => {
                    let mut fwd = ll::member_hdr_from(src_mid.unwrap_or(0)).to_vec();
                    if src_mid.is_none() {
                        // Python member_hdr_build(frm=None) -> 00 00
                        fwd = vec![0, 0];
                    }
                    fwd.extend_from_slice(payload);
                    self.queue(d, kind, fwd);
                    self.routed += 1;
                    self.lg(format!("[{}] kind {} to member {} ({} B)", src_addr, kind, to, payload.len()));
                }
                _ => {
                    self.dropped += 1;
                    self.lg(format!(
                        "[{}] kind {} to UNKNOWN member {}: dropped ({} B)",
                        src_addr,
                        kind,
                        to,
                        payload.len()
                    ));
                }
            }
            return;
        }
        if self.addressed_kinds.contains(&kind) {
            self.dropped += 1;
            let h = sec::hex(&data[..data.len().min(2)]);
            self.lg(format!("[{}] kind {} addressed kind but bad header {}: dropped", src_addr, kind, h));
            return;
        }
        let mut fwd = match src_mid {
            Some(m) => ll::member_hdr_from(m).to_vec(),
            None => vec![0, 0],
        };
        fwd.extend_from_slice(data);
        let mut n = 0;
        for &(_, d) in &mem {
            if d == src {
                continue;
            }
            self.queue(d, kind, fwd.clone());
            n += 1;
        }
        if n > 0 {
            self.broadcast += 1
        } else {
            self.dropped += 1
        }
        self.lg(format!("[{}] kind {} broadcast to {} member(s) ({} B)", src_addr, kind, n, data.len()));
    }

    fn queue(&mut self, dst: usize, kind: u8, data: Vec<u8>) {
        let p = &mut self.peers[dst];
        let q = match p.pending.iter_mut().position(|e| e.0 == kind) {
            Some(i) => &mut p.pending[i].1,
            None => {
                p.pending.push((kind, VecDeque::new()));
                &mut p.pending.last_mut().unwrap().1
            }
        };
        if q.len() >= MAX_PENDING {
            q.pop_front();
            self.dropped += 1;
        }
        q.push_back(data);
    }

    fn flush(&mut self, i: usize, now_ms: i64) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        let kinds: Vec<u8> = self.peers[i].pending.iter().map(|e| e.0).collect();
        for kind in kinds {
            loop {
                let p = &mut self.peers[i];
                let qi = p.pending.iter().position(|e| e.0 == kind).unwrap();
                if p.pending[qi].1.is_empty() || !p.chan_ready(kind) {
                    break;
                }
                let d = p.pending[qi].1.pop_front().unwrap();
                let l = p.ll.as_mut().unwrap();
                l.now_ms = now_ms;
                match l.send(kind, d) {
                    Some(m) => out.push((i, m)),
                    None => {
                        let a = pyaddr(&p.addr);
                        self.dropped += 1;
                        self.lg(format!("[{}] kind {} message longer than 255 B: dropped", a, kind));
                    }
                }
            }
        }
        out
    }

    fn wire(&mut self, pairs: Vec<(usize, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::with_capacity(pairs.len());
        for (i, plain) in pairs {
            let p = &self.peers[i];
            let frame = sec::py_frame(0, p.clock, &plain, COMPRESS_MIN);
            let w = sec::cbc_encrypt(&mut self.ks, &frame, &p.key, self.fb0);
            out.push((p.addr.clone(), w));
        }
        out
    }

    fn drain_ll_log(&mut self, i: usize) {
        let lines = std::mem::take(&mut self.peers[i].ll.as_mut().unwrap().log);
        let a = pyaddr(&self.peers[i].addr);
        for line in lines {
            if line.starts_with("resend") || line.starts_with("peer drop") {
                if line.starts_with('r') {
                    self.resends += 1
                } else {
                    self.ll_drops += 1
                }
                self.lg(format!("[{}] {}", a, line));
            }
        }
    }

    pub fn handle(&mut self, addr: &str, data: &[u8], now_ms: i64) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<(String, Vec<u8>)> = Vec::new();
        let i = match self.idx(addr) {
            Some(i) => i,
            None => {
                let clock = self.clock_base.wrapping_add((self.peers.len() as u32).wrapping_mul(0x0010_0000));
                self.peers.push(Peer::new(addr, clock, now_ms));
                self.peers.len() - 1
            }
        };
        let a = pyaddr(addr);
        if !self.peers[i].ready {
            let r = sec::kx_unwrap(&mut self.ks, data, &self.outer_key, self.fb0).and_then(|(inner, _)| {
                if inner.len() != sec::KEY_LEN {
                    Err(format!("inner share length {}", inner.len()))
                } else {
                    Ok(inner)
                }
            });
            match r {
                Err(ex) => {
                    self.peers[i].unknown += 1;
                    self.lg(format!("[{}] {}-byte datagram not KPS ({}) [unknown]", a, data.len(), ex));
                    if self.peers[i].unknown > 8 {
                        self.peers.remove(i);
                    }
                    return out;
                }
                Ok(inner) => {
                    let p = &mut self.peers[i];
                    p.key = sec::passive_share(p.clock, &inner, sec::SHARE_LEN);
                    p.ready = true;
                    let (key, clock) = (p.key.clone(), p.clock);
                    let m2 = sec::kx_wrap(&mut self.ks, &key, 1, clock, &self.outer_key, self.fb0);
                    let p = &mut self.peers[i];
                    p.ll = Some(LlPeer::new(now_ms));
                    p.last_ka = now_ms;
                    self.lg(format!("[{}] KX complete", a));
                    out.push((addr.to_string(), m2));
                    return out;
                }
            }
        }
        let frame = {
            let p = &self.peers[i];
            sec::cbc_decrypt(&mut self.ks, data, &p.key, self.fb0)
        };
        let plain = match sec::py_decode(&frame) {
            Some(p) => p,
            None => {
                if sec::kx_unwrap(&mut self.ks, data, &self.outer_key, self.fb0).is_ok() {
                    self.lg(format!("[{}] new KX from a known address: resetting peer", a));
                    self.peers.remove(i);
                    return self.handle(addr, data, now_ms);
                }
                self.lg(format!("[{}] Secure frame rejected ({} bytes)", a, data.len()));
                return out;
            }
        };
        let replies = self.peers[i].ll.as_mut().unwrap().on_inbound(now_ms, &plain);
        let bb = std::mem::take(&mut self.peers[i].ll.as_mut().unwrap().body_b);
        for (k, b) in bb {
            self.lg(format!("[{}] kind {} body B {} B: {}", a, k, b.len(), sec::hex(&b[..b.len().min(48)])));
        }
        let opened = std::mem::take(&mut self.peers[i].ll.as_mut().unwrap().opened);
        if opened.contains(&DS_KIND) {
            self.peers[i].ds_reset();
            self.lg(format!("[{}] key {} opened: datasync state reset", a, DS_KIND));
        }
        self.drain_ll_log(i);
        let mut pairs: Vec<(usize, Vec<u8>)> = replies.into_iter().map(|r| (i, r)).collect();
        let app = std::mem::take(&mut self.peers[i].ll.as_mut().unwrap().app_in);
        for (kind, d) in app {
            if kind > ll::K_SESSION {
                self.route(i, kind, &d);
            } else {
                self.lg(format!("[{}] kind {} data from client ignored: {}", a, kind, sec::hex(&d)));
            }
        }
        pairs.extend(self.session_msgs(now_ms));
        for j in 0..self.peers.len() {
            if self.peers[j].ll.is_some() {
                pairs.extend(self.flush(j, now_ms));
            }
        }
        out.extend(self.wire(pairs));
        out
    }

    pub fn tick(&mut self, now_ms: i64) -> Vec<(String, Vec<u8>)> {
        let mut pairs: Vec<(usize, Vec<u8>)> = Vec::new();
        // Removing peer i never shifts the indices < i already stored in `pairs`.
        let mut i = 0;
        while i < self.peers.len() {
            if self.peers[i].ll.is_none() {
                if now_ms - self.peers[i].created_ms >= 10000 {
                    self.peers.remove(i);
                    continue;
                }
                i += 1;
                continue;
            }
            let (resends, dropped) = self.peers[i].ll.as_mut().unwrap().tick(now_ms);
            self.drain_ll_log(i);
            if dropped {
                let (a, m) = (pyaddr(&self.peers[i].addr), self.peers[i].member_id);
                self.lg(format!("[{}] idle 10 s: dropping member {}", a, pynone(m)));
                self.peers.remove(i);
                continue;
            }
            pairs.extend(resends.into_iter().map(|r| (i, r)));
            let p = &mut self.peers[i];
            let l = p.ll.as_mut().unwrap();
            if l.syn_answered && now_ms - p.last_ka >= KEEPALIVE_MS {
                p.last_ka = now_ms;
                l.now_ms = now_ms;
                pairs.push((i, l.keepalive()));
            }
            i += 1;
        }
        if now_ms - self.last_stats >= STATS_MS {
            self.last_stats = now_ms;
            let lines: Vec<String> = self
                .peers
                .iter()
                .filter_map(|p| {
                    p.ll.as_ref().map(|l| {
                        format!(
                            "[{}] stats member {} srtt {} ms rttvar {:.1} rto {} ms resends {}",
                            pyaddr(&p.addr),
                            pynone(p.member_id),
                            ll::fmt_srtt(l.srtt),
                            l.rttvar,
                            l.rto_ms(0) as i64,
                            l.resends
                        )
                    })
                })
                .collect();
            for s in lines {
                self.lg(s);
            }
        }
        pairs.extend(self.session_msgs(now_ms));
        for j in 0..self.peers.len() {
            if self.peers[j].ll.is_some() {
                pairs.extend(self.flush(j, now_ms));
            }
        }
        self.wire(pairs)
    }
}

fn pynone(m: Option<u8>) -> String {
    match m {
        Some(v) => v.to_string(),
        None => "None".into(),
    }
}

fn pylist(v: &[u8]) -> String {
    format!("[{}]", v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "))
}
