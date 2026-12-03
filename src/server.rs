//! Port of pes17_gate_server.py: gate/account/menu (ncl over TCP+UDP), HTTP, STUN,
//! Friendly Lobby rooms + watch pushes, MOM/team lobby replies, relay probe.
//! The comments on WHY each reply looks like it does live in the Python original.
use crate::msgpack::{i, map, py_int, repr, s, V};
use crate::ncl::{self, frame_decode, frame_encode, payload_decode, payload_encode, peek_length};
use crate::schema::{self, blob_dict, raw_blob, SUCCESS};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const BUILD: &str = "2026-12-02-rust";
const CONSOLE_MAX: usize = 220;
const LAN_LOBBY_ID: i64 = 1;
const LAN_BLOCK_ID: i64 = 1;
const EULA_MIN_LINES: usize = 120;

const URL_TYPES: &[&str] = &[
    "RANK", "RANK_BYID", "PC_SPEC", "DOWNLOAD", "DOWNLOAD_ANNOUNCE", "DOWNLOAD_DESC", "KONAMIID",
    "KONAMIID_ALTER", "GAMEID_AUTH", "EULA_PES", "COMMU_STATS", "COMMU_MEMBERS_LIST_VS", "HTTP_TEST",
    "PATCH_DL", "ADFILE", "BANNER", "LOGO", "RECORD", "P2PMATCH", "ML_GAMEPLAYERHISTORY", "ML_PRICERANKING",
    "ML_POPULARRANKING", "ML_GAINRANKING", "ML_DIVISIONRANKING", "ML_DIVISIONRANKING_BYID", "ML_RANKING",
    "ML_RANKING_PLAYER", "ML_RANKING_BYID", "ML_MARKET_PLAYER_PARAM", "ML_MARKET_PLAYER_PARAM_SIZE",
    "ML_RIVAL_RANK", "ML_SPIKE", "ML_ITEM", "AVATAR", "NICKNAME", "MYKONAMI", "WIDGET", "TOPMENU", "TOPINFO",
    "FLOW", "MYPES_AUTH", "MYPES_STATS", "MYPES_GAMEPLAN_IMPORT", "DIVISION_RANK", "DIVISION_RANK_BYID",
    "WEB_API", "LIVE_UPDATE", "MYCLUB_RANKING", "MYCLUB_RANKING_BYID", "EULA_MYCLUB", "MYCLUB_AGENT_BANNER",
    "DMM_TOP", "DMM_BODY", "AUTH_XSTS", "AUTH_STEAM", "EULA_STORE", "STEAM_STORE_START", "STEAM_STORE_END",
    "STEAM_ITEM_LIST", "STEAM_STORE_STATE",
];

const EULA_TEXT: &str = "PES 2017 LAN SERVER - TERMS OF USE\n\nThis is a private local network server for playing Pro Evolution Soccer 2017\nwith friends on the same network.\n\n1. No data leaves your local network.\n2. Player names and IDs are stored only on the host PC (players.json).\n3. Press Accept to continue to online mode.\n";

// ------------------------------------------------------------------ logging
pub struct Logger {
    file: Mutex<Option<std::fs::File>>,
    pub verbose: AtomicBool,
    pub console: AtomicBool,
}

impl Logger {
    pub fn new(path: &PathBuf) -> Logger {
        let f = std::fs::OpenOptions::new().create(true).append(true).open(path).ok();
        Logger { file: Mutex::new(f), verbose: AtomicBool::new(false), console: AtomicBool::new(true) }
    }
    pub fn log(&self, tag: &str, msg: &str) {
        let line = format!("{} [{}] {}", chrono::Local::now().format("%H:%M:%S%.3f"), tag, msg);
        let mut f = self.file.lock().unwrap();
        if let Some(fh) = f.as_mut() {
            let _ = writeln!(fh, "{}", line);
        }
        if self.console.load(Ordering::Relaxed) {
            if self.verbose.load(Ordering::Relaxed) {
                println!("{}", line);
            } else {
                let first = line.split('\n').next().unwrap_or("");
                if first.chars().count() <= CONSOLE_MAX {
                    println!("{}", first);
                } else {
                    println!("{} ...", first.chars().take(CONSOLE_MAX).collect::<String>());
                }
            }
        }
    }
    fn hexdump(&self, data: &[u8]) -> String {
        if !self.verbose.load(Ordering::Relaxed) {
            return format!("    ({}B; hex dump off, set verbose = 1 in lan.ini)", data.len());
        }
        let mut out = Vec::new();
        for (n, c) in data.chunks(16).take(32).enumerate() {
            let hexs: Vec<String> = c.iter().map(|b| format!("{:02X}", b)).collect();
            let asc: String = c.iter().map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect();
            out.push(format!("    {:04X}: {:<47} {}", n * 16, hexs.join(" "), asc));
        }
        if data.len() > 512 {
            out.push(format!("    ... ({} more bytes)", data.len() - 512));
        }
        out.join("\n")
    }
}

// ------------------------------------------------------------------ config/state
#[derive(Clone)]
pub struct Config {
    pub base: PathBuf,
    pub advertise_ip: String,
    pub force_advertise: bool,
    pub http_port: u16,
    pub gate_port: u16,
    pub account_port: u16,
    pub menu_port: u16,
    pub stun_port: u16,
    pub relay_port: u16,
    pub result_str: String,
    pub svrgid: i64,
    pub svrlist_types: Vec<String>,
    pub svrlist_empty: bool,
    pub pairing: bool,
    pub auto_player: bool,
    pub player_name: String,
    pub netplay_params: bool,
    pub netplay: Vec<(String, i64)>,
    pub reply_seq_mode: String,
    pub reply_rqid_mode: String,
    pub reply_delay_ms: u64,
    pub close_after_reply: bool,
    pub proto_opt: String,
}

pub fn read_ini(path: &PathBuf) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Ok(b) = std::fs::read(path) {
        for line in String::from_utf8_lossy(&b).lines() {
            let line = line.split(';').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with('[') || !line.contains('=') {
                continue;
            }
            let (k, v) = line.split_once('=').unwrap();
            out.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    out
}

fn deep_merge(dst: &mut serde_json::Value, src: &serde_json::Value) {
    if let (Some(d), Some(sv)) = (dst.as_object_mut(), src.as_object()) {
        for (k, v) in sv {
            if k.starts_with('_') {
                continue;
            }
            match d.get_mut(k) {
                Some(dv) if dv.is_object() && v.is_object() => deep_merge(dv, v),
                _ => {
                    d.insert(k.clone(), strip_comments(v));
                }
            }
        }
    }
}

fn strip_comments(v: &serde_json::Value) -> serde_json::Value {
    match v.as_object() {
        Some(o) => serde_json::Value::Object(
            o.iter().filter(|(k, _)| !k.starts_with('_')).map(|(k, v)| (k.clone(), strip_comments(v))).collect(),
        ),
        None => v.clone(),
    }
}

impl Config {
    /// Build from lan.ini in `base` (+ proto_opt.json), like the Python main().
    pub fn load(base: PathBuf, advertise: Option<String>, lg: &Logger) -> Config {
        let ini = read_ini(&base.join("lan.ini"));
        let gi = |k: &str, d: i64| ini.get(k).and_then(|v| v.parse::<i64>().ok()).unwrap_or(d);
        let ini_host = ini.get("host").cloned().unwrap_or_default();
        let ip = match &advertise {
            Some(a) => a.clone(),
            None if !ini_host.is_empty() && ini_host != "127.0.0.1" => ini_host.clone(),
            None => lan_ip(),
        };
        let mut types: Vec<String> = vec!["GATE".into(), "ACCOUNT".into(), "MENU".into()];
        if let Some(t) = ini.get("svrlist_types").filter(|t| !t.trim().is_empty()) {
            types = t.split(',').map(|x| x.trim().to_uppercase()).filter(|x| !x.is_empty()).collect();
        }
        let netplay = vec![
            ("green_ping".to_string(), gi("np_green_ping", 100)),
            ("yellow_ping".to_string(), gi("np_yellow_ping", 200)),
        ];
        // proto_opt: built-in + proto_opt.json overrides
        let mut po = serde_json::json!({"P2P": {"OnlineSystem": {"VoiceChatEnable": false}},
                                         "CS": {"OnlineSystem": {"VoiceChatEnable": false}}});
        let pf = base.join("proto_opt.json");
        if pf.exists() {
            match std::fs::read_to_string(&pf).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) {
                Some(extra) if extra.is_object() => {
                    deep_merge(&mut po, &extra);
                    lg.log("MAIN", &format!("proto_opt from proto_opt.json: {}", po));
                }
                _ => lg.log("MAIN", "proto_opt.json IGNORED (not a JSON object): using game defaults"),
            }
        } else {
            lg.log("MAIN", "proto_opt: game defaults (no proto_opt.json)");
        }
        let c = Config {
            advertise_ip: ip,
            force_advertise: advertise.is_some(),
            http_port: gi("port", 8080) as u16,
            gate_port: gi("gate_port", 10000) as u16,
            account_port: gi("account_port", 10001) as u16,
            menu_port: gi("menu_port", 10002) as u16,
            stun_port: gi("stun_port", 3478) as u16,
            relay_port: gi("relay_port", 10010) as u16,
            result_str: ini.get("result_str").cloned().unwrap_or_default(),
            svrgid: gi("svrgid", 1),
            svrlist_types: types,
            svrlist_empty: gi("svrlist_empty", 0) != 0,
            pairing: gi("pairing", 0) != 0,
            auto_player: gi("auto_player", 1) != 0,
            player_name: ini.get("player_name").cloned().unwrap_or_default(),
            netplay_params: gi("netplay_params", 1) != 0,
            netplay,
            reply_seq_mode: ini.get("reply_seq_mode").cloned().unwrap_or_else(|| "echo".into()).to_lowercase(),
            reply_rqid_mode: ini.get("reply_rqid_mode").cloned().unwrap_or_else(|| "echo".into()).to_lowercase(),
            reply_delay_ms: gi("reply_delay_ms", 0).max(0) as u64,
            close_after_reply: gi("close_after_reply", 0) != 0,
            proto_opt: po.to_string(),
            base,
        };
        lg.verbose.store(gi("verbose", 0) != 0, Ordering::Relaxed);
        lg.log("MAIN", &format!("netplay params {}: {:?}", if c.netplay_params { "ON" } else { "OFF" }, c.netplay));
        lg.log(
            "MAIN",
            &format!(
                "lan.ini: host={} svrgid={} pairing={}",
                if ini_host.is_empty() { "(auto)".to_string() } else { ini_host },
                c.svrgid,
                c.pairing as i32
            ),
        );
        lg.log("MAIN", &format!("svrlist_types: {:?}", c.svrlist_types));
        c
    }
    fn port_for(&self, t: &str) -> u16 {
        match t.to_uppercase().as_str() {
            "GATE" => self.gate_port,
            "ACCOUNT" => self.account_port,
            "MENU" => self.menu_port,
            _ => self.gate_port,
        }
    }
    fn result_value(&self) -> String {
        if self.result_str.is_empty() {
            SUCCESS.into()
        } else {
            self.result_str.clone()
        }
    }
}

pub fn lan_ip() -> String {
    for probe in ["8.8.8.8:80", "192.168.255.255:9", "10.255.255.255:9"] {
        if let Ok(sk) = UdpSocket::bind("0.0.0.0:0") {
            if sk.connect(probe).is_ok() {
                if let Ok(a) = sk.local_addr() {
                    if !a.ip().is_unspecified() {
                        return a.ip().to_string();
                    }
                }
            }
        }
    }
    "127.0.0.1".into()
}

pub struct Session {
    pub n: u64,
    pub ip: String,
    stream: Mutex<TcpStream>,
    pub subs: Mutex<Vec<(String, V)>>, // msgid -> {"rqid", "seq", ...}
    pub cur_seq: Mutex<u32>,
    pub alive: AtomicBool,
    pub in_room: AtomicBool,
}

impl Session {
    fn send_raw(&self, srv: &Server, data: &[u8]) -> bool {
        if !self.alive.load(Ordering::Relaxed) {
            return false;
        }
        let mut st = self.stream.lock().unwrap();
        match st.write_all(data) {
            Ok(_) => true,
            Err(e) => {
                self.alive.store(false, Ordering::Relaxed);
                srv.lg.log("PUSH", &format!("conn#{} send failed: {:?}", self.n, e));
                false
            }
        }
    }
    fn send(&self, srv: &Server, mut obj: V, seq: u32) -> bool {
        for note in schema::coerce(&mut obj) {
            srv.lg.log("PUSH", &format!("conn#{} schema: {}", self.n, note));
        }
        let pl = payload_encode(&obj, true);
        let out = match frame_encode(0x60, seq, &pl) {
            Ok(o) => o,
            Err(e) => {
                srv.lg.log("PUSH", &format!("conn#{} cannot encode: {}", self.n, e));
                return false;
            }
        };
        srv.lg.log("PUSH", &format!("conn#{} >> {}", self.n, repr(&obj)));
        self.send_raw(srv, &out)
    }
    fn sub(&self, msgid: &str) -> Option<V> {
        self.subs.lock().unwrap().iter().find(|(m, _)| m == msgid).map(|(_, v)| v.clone())
    }
}

#[derive(Clone, Default)]
pub struct Room {
    owner: String,
    req: V,
    members: Vec<String>,
    number: i64,
    max_players: i64,
    guests: Vec<(String, V)>,
    sides: Vec<(String, String)>,
    entries: Vec<(String, String)>,
    gameenv: Option<V>,
    phase: Option<String>,
}

fn kv_get<'a, T>(v: &'a [(String, T)], k: &str) -> Option<&'a T> {
    v.iter().find(|(a, _)| a == k).map(|(_, b)| b)
}
fn kv_set<T>(v: &mut Vec<(String, T)>, k: &str, val: T) {
    if let Some(e) = v.iter_mut().find(|(a, _)| a == k) {
        e.1 = val;
    } else {
        v.push((k.to_string(), val));
    }
}
fn kv_del<T>(v: &mut Vec<(String, T)>, k: &str) {
    v.retain(|(a, _)| a != k);
}

#[derive(Default)]
pub struct State {
    players: serde_json::Map<String, serde_json::Value>, // ip -> {pid, name, date}
    lobby_members: Vec<String>,
    block_members: Vec<String>,
    rooms: Vec<(i64, Room)>, // sorted by id (ids only grow)
    next_room_id: i64,
    room_of: Vec<(String, i64)>,
    ntl: Vec<(String, V)>,
    ident: Vec<(String, V)>,
    sessions: Vec<Arc<Session>>,
    match_queue: Vec<(String, V)>, // pid -> req
}

impl State {
    fn room(&self, rid: i64) -> Option<&Room> {
        self.rooms.iter().find(|(r, _)| *r == rid).map(|(_, x)| x)
    }
    fn room_mut(&mut self, rid: i64) -> Option<&mut Room> {
        self.rooms.iter_mut().find(|(r, _)| *r == rid).map(|(_, x)| x)
    }
    fn room_of(&self, ip: &str) -> Option<i64> {
        kv_get(&self.room_of, ip).copied()
    }
    fn player(&self, ip: &str) -> Option<serde_json::Value> {
        self.players.get(ip).cloned()
    }
    fn leave_room(&mut self, ip: &str) {
        let rid = match self.room_of(ip) {
            Some(r) => r,
            None => return,
        };
        kv_del(&mut self.room_of, ip);
        let empty = match self.room_mut(rid) {
            None => return,
            Some(rm) => {
                rm.members.retain(|m| m != ip);
                kv_del(&mut rm.guests, ip);
                if !rm.members.is_empty() && rm.owner == ip {
                    rm.owner = rm.members[0].clone();
                }
                rm.members.is_empty()
            }
        };
        if empty {
            self.rooms.retain(|(r, _)| *r != rid);
        }
    }
}

pub fn pid_for_ip(ip: &str) -> i64 {
    let p: Vec<i64> = ip.split('.').filter_map(|x| x.parse().ok()).collect();
    if p.len() != 4 {
        return 100000;
    }
    100000 + p[2] * 256 + p[3]
}

type Action = Box<dyn FnOnce(&Server) + Send>;

pub struct Server {
    pub cfg: Config,
    pub lg: Arc<Logger>,
    st: Mutex<State>,
    conn_n: AtomicU64,
}

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl Server {
    pub fn new(cfg: Config, lg: Arc<Logger>) -> Arc<Server> {
        let mut st = State { next_room_id: 1000, ..Default::default() };
        if let Ok(t) = std::fs::read_to_string(cfg.base.join("players.json")) {
            if let Ok(serde_json::Value::Object(o)) = serde_json::from_str(&t) {
                st.players = o;
            }
        }
        Arc::new(Server { cfg, lg, st: Mutex::new(st), conn_n: AtomicU64::new(0) })
    }

    fn log(&self, tag: &str, msg: &str) {
        self.lg.log(tag, msg)
    }

    fn reply_ip(&self, local_ip: &Option<String>) -> String {
        if self.cfg.force_advertise {
            return self.cfg.advertise_ip.clone();
        }
        match local_ip {
            Some(ip) if !ip.starts_with("0.") => ip.clone(),
            _ => self.cfg.advertise_ip.clone(),
        }
    }

    // ---------------- players
    fn save_players(&self, st: &State) {
        let t = serde_json::to_string_pretty(&serde_json::Value::Object(st.players.clone())).unwrap_or_default();
        if let Err(e) = std::fs::write(self.cfg.base.join("players.json"), t) {
            self.log("MAIN", &format!("cannot save players.json: {}", e));
        }
    }
    fn player_for(&self, ip: &str) -> Option<serde_json::Value> {
        self.st.lock().unwrap().player(ip)
    }
    fn player_by_pid(&self, pid: Option<&V>) -> Option<serde_json::Value> {
        let pid = py_int(pid?)?;
        let st = self.st.lock().unwrap();
        st.players.values().find(|p| p.get("pid").and_then(|x| x.as_i64()) == Some(pid)).cloned()
    }
    fn create_player(&self, ip: &str, name: &str) -> serde_json::Value {
        let mut st = self.st.lock().unwrap();
        let name: String = name.chars().take(32).collect();
        let p = serde_json::json!({"pid": pid_for_ip(ip), "name": name, "date": now_unix()});
        st.players.insert(ip.to_string(), p.clone());
        self.save_players(&st);
        p
    }
    fn pid_of(&self, ip: &str) -> i64 {
        self.player_for(ip).and_then(|p| p.get("pid").and_then(|x| x.as_i64())).unwrap_or_else(|| pid_for_ip(ip))
    }
    fn pname(p: &serde_json::Value) -> String {
        p.get("name").and_then(|x| x.as_str()).unwrap_or("PLAYER").to_string()
    }
    fn player_record(p: &serde_json::Value) -> V {
        map(vec![
            ("pid", i(p.get("pid").and_then(|x| x.as_i64()).unwrap_or(0))),
            ("date", i(p.get("date").and_then(|x| x.as_i64()).unwrap_or(0))),
            ("point", i(0)),
            ("name", s(&Self::pname(p))),
            ("match_num", i(0)),
            ("division", s("1")),
            ("rating", i(1000)),
        ])
    }

    // ---------------- sessions / pushes
    fn session(&self, n: u64) -> Option<Arc<Session>> {
        self.st.lock().unwrap().sessions.iter().find(|x| x.n == n).cloned()
    }
    fn subscribe(&self, n: u64, msgid: &str, rqid: &V, extra: Vec<(&str, V)>) {
        if let Some(sess) = self.session(n) {
            let seq = *sess.cur_seq.lock().unwrap() as i64;
            let mut m = map(vec![("rqid", rqid.clone()), ("seq", i(seq))]);
            for (k, v) in extra {
                m.set(k, v);
            }
            let mut subs = sess.subs.lock().unwrap();
            kv_set(&mut subs, msgid, m);
        }
    }
    fn mark_in_room(&self, n: u64, flag: bool) {
        if let Some(sess) = self.session(n) {
            sess.in_room.store(flag, Ordering::Relaxed);
        }
    }

    fn push_watch(&self, msgid: &str, list_type: &str, key_name: &str, entries: Vec<V>, room: Option<i64>) {
        let sessions = self.st.lock().unwrap().sessions.clone();
        for sess in sessions {
            let sub = match sess.sub(msgid) {
                Some(x) => x,
                None => continue,
            };
            if let Some(rid) = room {
                if sub.get("room_id").and_then(py_int) != Some(rid) {
                    continue;
                }
            }
            let seq = sub.get("seq").and_then(py_int).unwrap_or(1) as u32;
            let msg = map(vec![
                ("msgid", s(msgid)),
                ("rqid", sub.get("rqid").cloned().unwrap_or(i(0))),
                ("result", s(SUCCESS)),
                ("list_type", s(list_type)),
                ("list_num", i(entries.len() as i64)),
                ("list_key_name", s(key_name)),
                ("list_data", V::Arr(entries.clone())),
            ]);
            sess.send(self, msg, seq);
            self.log(
                "PUSH",
                &format!(
                    "conn#{} {} {} {} entr{}",
                    sess.n,
                    msgid,
                    list_type,
                    entries.len(),
                    if entries.len() == 1 { "y" } else { "ies" }
                ),
            );
        }
    }

    fn push_notice(&self, watch: &str, pids: &[V], data: &V) {
        let want: Vec<i64> = pids.iter().filter_map(py_int).collect();
        let (targets, inroom) = {
            let st = self.st.lock().unwrap();
            let ips: Vec<String> = st
                .players
                .iter()
                .filter(|(_, p)| p.get("pid").and_then(|x| x.as_i64()).map(|x| want.contains(&x)).unwrap_or(false))
                .map(|(ip, _)| ip.clone())
                .collect();
            let t: Vec<Arc<Session>> = st
                .sessions
                .iter()
                .filter(|x| x.alive.load(Ordering::Relaxed) && ips.contains(&x.ip))
                .cloned()
                .collect();
            let r: Vec<Arc<Session>> = t.iter().filter(|x| x.in_room.load(Ordering::Relaxed)).cloned().collect();
            (t, r)
        };
        let send_to = if inroom.is_empty() { &targets } else { &inroom };
        for x in send_to {
            let seq = *x.cur_seq.lock().unwrap();
            x.send(self, map(vec![("msgid", s(watch)), ("rqid", i(0)), ("result", s(SUCCESS)), ("data", data.clone())]), seq);
            self.log("PUSH", &format!("conn#{} {} data={}", x.n, watch, repr(data)));
        }
        if targets.is_empty() {
            let mut w = want.clone();
            w.sort();
            self.log("PUSH", &format!("{}: no session for pids {:?}", watch, w));
        }
    }

    fn room_targets(&self, members: &[String]) -> Vec<Arc<Session>> {
        self.st
            .lock()
            .unwrap()
            .sessions
            .iter()
            .filter(|x| x.alive.load(Ordering::Relaxed) && members.contains(&x.ip) && x.in_room.load(Ordering::Relaxed))
            .cloned()
            .collect()
    }

    fn push_entry_game(&self, rid: i64) {
        let rm = match self.st.lock().unwrap().room(rid).cloned() {
            Some(r) => r,
            None => return,
        };
        let lst: Vec<V> = rm
            .members
            .iter()
            .enumerate()
            .map(|(n, ip)| {
                map(vec![
                    ("pid", i(self.pid_of(ip))),
                    ("entryNum", i(n as i64)),
                    ("gameNum", i(if kv_get(&rm.entries, ip).map(|e| e == "TRUE").unwrap_or(false) { 0 } else { -1 })),
                ])
            })
            .collect();
        for x in self.room_targets(&rm.members) {
            let seq = *x.cur_seq.lock().unwrap();
            x.send(
                self,
                map(vec![
                    ("msgid", s("CMD_WATCH_ENTRY_GAME")),
                    ("rqid", i(0)),
                    ("result", s(SUCCESS)),
                    ("entry_count", i(lst.len() as i64)),
                    ("entrygame", V::Arr(lst.clone())),
                ]),
                seq,
            );
            self.log("PUSH", &format!("conn#{} CMD_WATCH_ENTRY_GAME {}", x.n, repr(&V::Arr(lst.clone()))));
        }
    }

    fn push_roomstate(&self, rid: i64, state: &str) {
        let rm = match self.st.lock().unwrap().room(rid).cloned() {
            Some(r) => r,
            None => return,
        };
        let pw = V::str_or(rm.req.get("password"), "");
        let msg = map(vec![
            ("msgid", s("CMD_WATCH_ROOMSTATE")),
            ("rqid", i(0)),
            ("result", s(SUCCESS)),
            ("event", s("StateChanged")),
            ("owner_pid", i(self.pid_of(&rm.owner))),
            ("state", s(state)),
            ("password", s(&pw)),
        ]);
        for x in self.room_targets(&rm.members) {
            let seq = *x.cur_seq.lock().unwrap();
            x.send(self, msg.clone(), seq);
            self.log("PUSH", &format!("conn#{} CMD_WATCH_ROOMSTATE StateChanged state={}", x.n, state));
        }
    }

    fn push_room_list(&self, list_type: &str, rid: i64) {
        let entries = if list_type == "DEL" {
            vec![map(vec![("room_id", i(rid))])]
        } else {
            let rm = match self.st.lock().unwrap().room(rid).cloned() {
                Some(r) => r,
                None => return,
            };
            vec![self.room_record(rid, &rm)]
        };
        self.push_watch("CMD_REQWATCHL_ROOMLIST", list_type, "room_id", entries, None);
    }

    fn push_room_players(&self, rid: i64, list_type: &str, ips: &[String]) {
        let (owner, members) = match self.st.lock().unwrap().room(rid) {
            Some(rm) => (Some(rm.owner.clone()), rm.members.clone()),
            None => (None, vec![]),
        };
        let entries: Vec<V> = if list_type == "DEL" {
            ips.iter().map(|ip| map(vec![("pid", i(self.pid_of(ip)))])).collect()
        } else {
            ips.iter()
                .map(|ip| {
                    let idx = members.iter().position(|m| m == ip).unwrap_or(0);
                    self.room_member_record(ip, idx, owner.as_deref() == Some(ip))
                })
                .collect()
        };
        self.push_watch("CMD_REQWATCHL_ROOMPLAYERLIST_NTL", list_type, "pid", entries, Some(rid));
    }

    fn drop_from_room(&self, ip: &str) {
        let (rid, still) = {
            let mut st = self.st.lock().unwrap();
            let rid = st.room_of(ip);
            st.leave_room(ip);
            let still = rid.map(|r| st.room(r).is_some()).unwrap_or(false);
            if still {
                st.room_mut(rid.unwrap()).unwrap().phase = Some("WAITING".into());
            }
            (rid, still)
        };
        let rid = match rid {
            Some(r) => r,
            None => return,
        };
        if still {
            self.push_room_players(rid, "DEL", &[ip.to_string()]);
        }
        self.push_room_list(if still { "UPDATE" } else { "DEL" }, rid);
    }

    fn side_of(st: &State, ip: &str) -> String {
        st.room_of(ip)
            .and_then(|r| st.room(r))
            .and_then(|rm| kv_get(&rm.sides, ip).cloned())
            .unwrap_or_else(|| "NONE".into())
    }

    fn room_member_record(&self, ip: &str, index: usize, is_owner: bool) -> V {
        let p = self.player_for(ip);
        let (pid, name) = match &p {
            Some(p) => (p.get("pid").and_then(|x| x.as_i64()).unwrap_or(0), Self::pname(p)),
            None => (pid_for_ip(ip), "PLAYER".to_string()),
        };
        let (ntl, ident, guest, side) = {
            let st = self.st.lock().unwrap();
            let ntl = kv_get(&st.ntl, ip).cloned().unwrap_or(V::Map(vec![]));
            let ident = kv_get(&st.ident, ip).cloned().unwrap_or(V::Map(vec![]));
            let guest = st
                .room_of(ip)
                .and_then(|r| st.room(r))
                .and_then(|rm| kv_get(&rm.guests, ip).cloned())
                .unwrap_or(V::Map(vec![]));
            (ntl, ident, guest, Self::side_of(&st, ip))
        };
        let empty = map(vec![("address_family", i(0)), ("sa_data", s(""))]);
        let addr = |k: &str| match ntl.get(k) {
            Some(v) if v.truthy() => v.clone(),
            _ => empty.clone(),
        };
        let mut rec = map(vec![
            ("pid", i(pid)),
            ("name", s(&name)),
            ("room_player_id", i(index as i64 + 1)),
            ("room_entry_no", i(index as i64)),
            ("game_entry_no", i(index as i64)),
            ("lang", s("US")),
            ("is_owner", s(if is_owner { "YES" } else { "NO" })),
            ("side", s(&side)),
            ("host_addr", addr("host_addr")),
            ("reflexive_addr", addr("reflexive_addr")),
            ("relayed_addr", addr("relayed_addr")),
            ("ntl_nat_type", ntl.get("ntl_nat_type").cloned().unwrap_or(i(0))),
            ("is_quality_bad", s("NO")),
            ("has_guest", s(if guest.truthy() { "YES" } else { "NO" })),
        ]);
        for k in ["ina", "ina_online", "port_online", "ab_enet", "ab_online", "xnaddr"] {
            if let Some(v) = ntl.get(k) {
                rec.set(k, v.clone());
            }
        }
        for k in ["npid", "xuid", "xuid_one"] {
            if let Some(v) = ident.get(k) {
                rec.set(k, v.clone());
            }
        }
        if guest.truthy() {
            rec.set("guest_info", guest);
        }
        rec
    }

    fn room_record(&self, rid: i64, rm: &Room) -> V {
        let q = &rm.req;
        let gamers: Vec<V> = rm
            .members
            .iter()
            .enumerate()
            .map(|(n, ip)| {
                map(vec![
                    ("pid", i(self.pid_of(ip))),
                    ("is_room_owner", s(if *ip == rm.owner { "YES" } else { "NO" })),
                    ("side", s(kv_get(&rm.sides, ip).map(|x| x.as_str()).unwrap_or("NONE"))),
                    ("enter_no", i(n as i64)),
                    ("game_no", i(n as i64)),
                ])
            })
            .collect();
        let owner_name = self.player_for(&rm.owner).map(|p| Self::pname(&p)).unwrap_or_else(|| "PLAYER".into());
        let oid = kv_get(&self.st.lock().unwrap().ident, &rm.owner).cloned();
        let mut owner_pname = map(vec![("name", s(&owner_name))]);
        if let Some(n) = oid.as_ref().and_then(|o| o.get("npid")) {
            owner_pname.set("npid", n.clone());
        }
        let gameenv = match &rm.gameenv {
            Some(g) if g.truthy() => g.clone(),
            _ => map(vec![
                ("gametime", i(V::int_or(q.get("gametime"), 10).unwrap_or(10))),
                ("injury", s("YES")),
                ("ball_type", i(0)),
                ("substitution", i(3)),
            ]),
        };
        map(vec![
            ("room_id", i(rid)),
            ("name", s(&V::str_or(q.get("name"), "Room"))),
            ("status", s("WAIT")),
            ("game_phase", s(rm.phase.as_deref().unwrap_or("WAITING"))),
            ("gameenv", gameenv),
            ("gamer", V::Arr(gamers)),
            ("owner_pname", owner_pname),
            ("max_players", i(V::int_or(q.get("max_players"), 2).unwrap_or(2))),
            ("gamer_num", i(rm.members.len() as i64)),
            ("room_user_count", i(rm.members.len() as i64)),
            ("is_passwd", s(if q.get("password").map(|x| x.truthy()).unwrap_or(false) { "YES" } else { "NO" })),
            ("is_invite_limit", s(&V::str_or(q.get("is_invite_limit"), "NO"))),
            ("is_anyplayers", s(&V::str_or(q.get("is_anyplayers"), "NO"))),
            ("is_select_gk", s(&V::str_or(q.get("is_select_gk"), "NO"))),
            ("vs_com", s(&V::str_or(q.get("vs_com"), "PL_VS_PL"))),
            ("owner_lang", s("US")),
            ("room_number", i(rm.number)),
            ("game_rating_limit", s(&V::str_or(q.get("game_rating_limit"), ""))),
            ("auto_start_num", i(V::int_or(q.get("auto_start_num"), 0).unwrap_or(0))),
            ("xuid", i(0)),
            ("xuid_one", s("")),
        ])
    }

    fn relay_record(&self, local_ip: &Option<String>) -> V {
        map(vec![
            ("gamerelay_index", i(0)),
            ("ip_addr", s(&self.reply_ip(local_ip))),
            ("port", i(self.cfg.relay_port as i64)),
            ("sg_identifier", s("LAN")),
            ("grid", i(0)),
        ])
    }

    // ---------------- the command handler
    /// (response or None, actions to run after the reply is sent)
    fn build_response(&self, req: &V, n: u64, peer_ip: &str, local_ip: &Option<String>) -> (Option<V>, Vec<Action>) {
        let msgid = req.get("msgid").map(|m| m.py_str()).filter(|m| !m.is_empty() && m != "None").unwrap_or_default();
        let rqid = req.get("rqid").cloned().unwrap_or(i(0));
        let mut r = map(vec![("msgid", s(&msgid)), ("rqid", rqid.clone()), ("result", s(&self.cfg.result_value()))]);
        let mut after: Vec<Action> = Vec::new();
        let cfg = &self.cfg;
        let peer = peer_ip.to_string();
        let res_ok = |r: &V| r.get("result").map(|x| x.py_str()) == Some(SUCCESS.to_string());

        match msgid.as_str() {
            "CMD_GET_SVRLIST" => {
                let stype = V::str_or(req.get("svrtype"), "GATE").to_uppercase();
                let mut types = vec![stype.clone()];
                types.extend(cfg.svrlist_types.iter().filter(|t| **t != stype).cloned());
                let mut entries: Vec<V> = types
                    .iter()
                    .map(|t| {
                        V::Bin(crate::msgpack::packb(&map(vec![
                            ("svrtype", s(t)),
                            ("svrport", i(cfg.port_for(t) as i64)),
                            ("svraddr", s(&self.reply_ip(local_ip))),
                            ("max_player_num", i(100)),
                            ("player_num", i(0)),
                            ("svrgid", i(cfg.svrgid)),
                        ])))
                    })
                    .collect();
                if cfg.svrlist_empty {
                    entries.clear();
                }
                r.set("server_num", i(entries.len() as i64));
                r.set("svrlist", V::Arr(entries));
                self.log(
                    "NCL",
                    &format!(
                        "conn#{} server list {:?} -> {}:{}{}",
                        n,
                        types,
                        self.reply_ip(local_ip),
                        cfg.port_for(&stype),
                        if types.len() == 1 { String::new() } else { format!(" (+{} more entries)", types.len() - 1) }
                    ),
                );
            }
            "CMD_GET_SVRTIME" => r.set("date", i(now_unix())),
            "CMD_GET_SERVER_ENV" => {
                for (k, v) in [
                    ("normalend_all_rate_level", i(0)),
                    ("normalend_10_rate_level", i(0)),
                    ("manner_warning_at_login", i(0)),
                    ("manner_warning_at_result", i(0)),
                    ("ntl_allow_rtt_peak", i(1000)),
                    ("ntl_allow_rtt_avg", i(500)),
                    ("proto_opt", s(&cfg.proto_opt)),
                    ("max_division", i(10)),
                    ("teamlobby_game_rating_border_normal", i(0)),
                    ("teamlobby_game_rating_border_hard", i(0)),
                    ("matching_retry_max", i(3)),
                    ("ps3_use_http_only", i(0)),
                    ("cheat_border_time", i(0)),
                    ("is_revision_check", i(0)),
                    ("quality_check_wait_sec", i(3600)),
                    ("trigger_keep_alive", i(1)),
                    ("matchrejectpid_max", i(3)),
                    ("match_client_timeout_load_timeout", i(180)),
                    ("match_client_timeout_long_outofplay", i(120)),
                    ("match_client_timeout_init_not_end", i(240)),
                    ("match_client_timeout_cmd_lack", i(180)),
                ] {
                    r.set(k, v);
                }
            }
            "CMD_GET_PLAYERINFO" => {
                let p = self.player_by_pid(req.get("pid")).or_else(|| self.player_for(&peer));
                let name = p.as_ref().and_then(|p| p.get("name").and_then(|x| x.as_str()).map(|x| x.to_string()));
                let name = name.filter(|x| !x.is_empty()).unwrap_or_else(|| "PLAYER".into());
                for (k, v) in [
                    ("name", s(&name)),
                    ("xuid", s("")),
                    ("xuid_one", s("")),
                    ("manner", i(100)),
                    ("disconnect_rate", i(0)),
                    ("favoriteTeam", i(0)),
                    ("favoritePlayer", i(0)),
                    ("intro", s("")),
                    ("division", i(1)),
                    ("rating", i(1000)),
                    ("match_num", i(0)),
                    ("win_num", i(0)),
                    ("lose_num", i(0)),
                    ("draw_num", i(0)),
                    ("contWin_num", i(0)),
                    ("contWinMax_num", i(0)),
                    ("goal", i(0)),
                    ("lostGoal", i(0)),
                    ("list_num", i(0)),
                    ("compe_list", V::Arr(vec![])),
                ] {
                    r.set(k, v);
                }
            }
            "CMD_GET_SVRVERSION" => {
                let pv = V::str_or(req.get("patch_version"), "1.01.00");
                r.set("version", s(&pv));
                r.set("patch_version", s(&pv));
                r.set("dlc_version", s(&V::str_or(req.get("dlc_version"), "0.00")));
                r.set("livedata_version", s(&V::str_or(req.get("livedata_version"), "")));
                r.set("eula_version", s("1"));
                r.set("eula_myclub_version", s("1"));
            }
            "CMD_GET_URLLIST" => {
                let base = format!("http://{}:{}/u/", self.reply_ip(local_ip), cfg.http_port);
                let ulist: Vec<V> = URL_TYPES
                    .iter()
                    .enumerate()
                    .map(|(n, t)| map(vec![("type", s(t)), ("url", s(&format!("{}{}", base, n)))]))
                    .collect();
                r.set("url_num", i(ulist.len() as i64));
                r.set("ulist", V::Arr(ulist));
            }
            "CMD_GET_CHALLENGECODE" => r.set("challenge_code", s("0000000000000000")),
            "CMD_LOGIN" => {}
            "CMD_AUTH_NPTICKET" => r.set("account_id", s("1000")),
            "CMD_GET_PLAYERLIST" => {
                let mut p = self.player_for(&peer);
                if p.is_none() && cfg.auto_player {
                    let name = if cfg.player_name.is_empty() {
                        format!("Player{}", peer.rsplit('.').next().unwrap_or(""))
                    } else {
                        cfg.player_name.clone()
                    };
                    let np = self.create_player(&peer, &name);
                    self.log("NCL", &format!("conn#{} auto-created player {}", n, np));
                    p = Some(np);
                }
                r.set("player_count", i(if p.is_some() { 1 } else { 0 }));
                if let Some(p) = &p {
                    r.set("player_data", Self::player_record(p));
                }
                self.log(
                    "NCL",
                    &format!("conn#{} player for {}: {}", n, peer, p.map(|x| x.to_string()).unwrap_or("None".into())),
                );
            }
            "CMD_CREATE_PLAYER" => {
                let p = self.create_player(&peer, &V::str_or(req.get("name"), "PLAYER"));
                self.log("NCL", &format!("conn#{} created player {} for {}", n, p, peer));
            }
            "CMD_SET_CURRENTPLAYER" => {
                let mut ident = V::Map(vec![]);
                if let Some(rb) = raw_blob(req.get("npid")) {
                    ident.set("npid", rb);
                }
                for k in ["xuid", "xuid_one"] {
                    if let Some(v) = req.get(k) {
                        ident.set(k, v.clone());
                    }
                }
                kv_set(&mut self.st.lock().unwrap().ident, &peer, ident);
                let p = match self.player_for(&peer) {
                    Some(p) => p,
                    None => self.create_player(&peer, &V::str_or(req.get("name"), "PLAYER")),
                };
                self.log(
                    "NCL",
                    &format!("conn#{} current player {} (lang={})", n, p, repr(req.get("lang").unwrap_or(&V::Nil))),
                );
                if cfg.netplay_params {
                    for (k, v) in &cfg.netplay {
                        r.set(k, i(*v));
                    }
                }
            }
            "CMD_SEND_IPANDPORT_NTL" => {
                let mut ntl = map(vec![("ntl_nat_type", req.get("ntl_nat_type").cloned().unwrap_or(i(0)))]);
                for k in ["host_addr", "reflexive_addr", "relayed_addr", "xnaddr"] {
                    if let Some(rb) = raw_blob(req.get(k)) {
                        ntl.set(k, rb);
                    }
                }
                if let V::Map(m) = blob_dict(ntl.get("xnaddr")) {
                    for (k, v) in m {
                        if matches!(v, V::Int(_)) {
                            ntl.set(&k.py_str(), v);
                        }
                    }
                }
                let desc: Vec<String> = ["host_addr", "reflexive_addr", "relayed_addr"]
                    .iter()
                    .map(|k| format!("'{}': '{}'", k, describe_sockaddr(&blob_dict(ntl.get(k)))))
                    .collect();
                self.log(
                    "NCL",
                    &format!(
                        "conn#{} NTL addresses of {}: {{{}}} nat_type={}",
                        n,
                        peer,
                        desc.join(", "),
                        repr(ntl.get("ntl_nat_type").unwrap())
                    ),
                );
                kv_set(&mut self.st.lock().unwrap().ntl, &peer, ntl);
            }
            "CMD_GET_LOBBYLIST" => {
                let count = self.st.lock().unwrap().lobby_members.len() as i64;
                r.set("lobby_list_num", i(1));
                r.set(
                    "lobby_list",
                    V::Arr(vec![map(vec![
                        ("lobby_id", i(LAN_LOBBY_ID)),
                        ("name", s("LAN Lobby")),
                        ("player_num", i(count)),
                        ("player_num_max", i(100)),
                        ("gamerelay_index", i(0)),
                    ])]),
                );
            }
            "CMD_JOIN_LOBBY" => {
                let mut st = self.st.lock().unwrap();
                if !st.lobby_members.contains(&peer) {
                    st.lobby_members.push(peer.clone());
                }
                drop(st);
                r.set("gamerelay_web_url", s(""));
                self.log(
                    "NCL",
                    &format!("conn#{} {} joined lobby {}", n, peer, repr(req.get("lobby_id").unwrap_or(&V::Nil))),
                );
            }
            "CMD_GET_LOBBYINFO" => {
                r.set("has_info", s("NO"));
                r.set("title", s("LAN Lobby"));
                r.set("sentence_info", s(""));
                r.set("sentence_intro", s(""));
            }
            "CMD_LEAVE_LOBBY" => self.st.lock().unwrap().lobby_members.retain(|x| *x != peer),
            "CMD_GET_BLOCKLIST" => {
                let count = self.st.lock().unwrap().block_members.len() as i64;
                r.set("count", i(1));
                r.set(
                    "bklist",
                    V::Arr(vec![map(vec![
                        ("name", s("LAN")),
                        ("player_num", i(count)),
                        ("max_player_num", i(100)),
                        ("block_id", i(LAN_BLOCK_ID)),
                    ])]),
                );
            }
            "CMD_JOIN_BLOCK" => {
                let mut st = self.st.lock().unwrap();
                if !st.block_members.contains(&peer) {
                    st.block_members.push(peer.clone());
                }
                drop(st);
                self.log(
                    "NCL",
                    &format!("conn#{} {} joined block {}", n, peer, repr(req.get("block_id").unwrap_or(&V::Nil))),
                );
            }
            "CMD_LEAVE_BLOCK" => self.st.lock().unwrap().block_members.retain(|x| *x != peer),
            "CMD_REQWATCH_BLOCK" => {
                let count = self.st.lock().unwrap().block_members.len() as i64;
                r.set("block", map(vec![("block_id", i(LAN_BLOCK_ID)), ("block_user_count", i(count))]));
            }
            "CMD_REQWATCHL_BLOCK_MATCH_LIST" => {
                r.set("list_type", s("ADD"));
                r.set("list_num", i(0));
                r.set("list_key_name", s("room_id"));
                r.set("list_data", V::Arr(vec![]));
                self.subscribe(n, &msgid, &rqid, vec![]);
            }
            "CMD_REQWATCHL_ROOMLIST" => {
                let rooms = self.st.lock().unwrap().rooms.clone();
                let data: Vec<V> = rooms.iter().map(|(rid, rm)| self.room_record(*rid, rm)).collect();
                let ids: Vec<i64> = rooms.iter().map(|(rid, _)| *rid).collect();
                r.set("list_type", s("ADD"));
                r.set("list_num", i(data.len() as i64));
                r.set("list_key_name", s("room_id"));
                r.set("list_data", V::Arr(data));
                self.subscribe(n, &msgid, &rqid, vec![]);
                self.log("NCL", &format!("conn#{} room list: {:?} (watching)", n, ids));
            }
            "CMD_CREATEJOIN_ROOM" => {
                let room_id = {
                    let mut st = self.st.lock().unwrap();
                    st.next_room_id += 1;
                    let room_id = st.next_room_id;
                    st.leave_room(&peer);
                    st.rooms.push((
                        room_id,
                        Room {
                            owner: peer.clone(),
                            req: req.clone(),
                            members: vec![peer.clone()],
                            number: room_id - 1000,
                            max_players: V::int_or(req.get("max_players"), 2).unwrap_or(2),
                            ..Default::default()
                        },
                    ));
                    kv_set(&mut st.room_of, &peer, room_id);
                    room_id
                };
                r.set("room_id", i(room_id));
                self.mark_in_room(n, true);
                after.push(Box::new(move |srv: &Server| srv.push_room_list("ADD", room_id)));
                self.log(
                    "NCL",
                    &format!(
                        "conn#{} {} created room {} {} (max {})",
                        n,
                        peer,
                        room_id,
                        repr(req.get("name").unwrap_or(&V::Nil)),
                        repr(req.get("max_players").unwrap_or(&V::Nil))
                    ),
                );
            }
            "CMD_SET_GAMEENV" => {
                let rb = raw_blob(req.get("game_env"));
                let rid = {
                    let mut st = self.st.lock().unwrap();
                    let rid = st.room_of(&peer);
                    if let (Some(r0), Some(rb)) = (rid, rb) {
                        if let Some(rm) = st.room_mut(r0) {
                            rm.gameenv = Some(rb);
                        }
                    }
                    rid.filter(|r0| st.room(*r0).is_some())
                };
                if let Some(rid) = rid {
                    after.push(Box::new(move |srv: &Server| srv.push_room_list("UPDATE", rid)));
                }
            }
            "CMD_SEND_SYSTEM_NOTICE" | "CMD_SEND_NOTICE" => {
                let watch = msgid.replace("CMD_SEND_", "CMD_WATCH_");
                let pids = match req.get("pid_list") {
                    Some(V::Arr(a)) => a.clone(),
                    _ => vec![],
                };
                let data = match req.get("data") {
                    Some(d) if d.truthy() => d.clone(),
                    _ => s(""),
                };
                after.push(Box::new(move |srv: &Server| srv.push_notice(&watch, &pids, &data)));
            }
            "CMD_SET_GAMEMEMBER" => {
                let (rid, all_in) = {
                    let mut st = self.st.lock().unwrap();
                    let rid = st.room_of(&peer);
                    let rm = rid.and_then(|x| st.room(x)).cloned();
                    match &rm {
                        None => r.set("result", s("ERR_NOTINROOM")),
                        Some(rm) if rm.members.len() < 2 => r.set("result", s("ERR_PLAYERISNOTENOUGH")),
                        _ => {}
                    }
                    let all_in = rm
                        .as_ref()
                        .map(|rm| {
                            rm.members.len() >= 2
                                && rm.members.iter().all(|ip| kv_get(&rm.entries, ip).map(|e| e == "TRUE").unwrap_or(false))
                        })
                        .unwrap_or(false);
                    if all_in && res_ok(&r) {
                        st.room_mut(rid.unwrap()).unwrap().phase = Some("SETENV".into());
                    }
                    (rid, all_in)
                };
                if all_in && res_ok(&r) {
                    let rid = rid.unwrap();
                    after.push(Box::new(move |srv: &Server| {
                        srv.push_roomstate(rid, "SETENV");
                        srv.push_room_list("UPDATE", rid);
                    }));
                }
                self.log(
                    "NCL",
                    &format!("conn#{} set gamemember room {} -> {}", n, pyopt(rid), r.get("result").unwrap().py_str()),
                );
            }
            "CMD_ENTRY_GAME" => {
                let side = V::str_or(req.get("side"), "NONE");
                let entry = V::str_or(req.get("entry"), "FALSE");
                let rid = {
                    let mut st = self.st.lock().unwrap();
                    let rid = st.room_of(&peer);
                    match rid.and_then(|x| st.room_mut(x)) {
                        Some(rm) => {
                            kv_set(&mut rm.sides, &peer, side.clone());
                            kv_set(&mut rm.entries, &peer, entry.clone());
                            rid
                        }
                        None => None,
                    }
                };
                match rid {
                    None => r.set("result", s("ERR_ROOMNOTFOUND")),
                    Some(rid) => {
                        r.set("entryflag", s(&entry));
                        r.set("gameNum", i(if entry == "TRUE" { 0 } else { -1 }));
                        let ip = peer.clone();
                        after.push(Box::new(move |srv: &Server| {
                            srv.push_room_players(rid, "UPDATE", &[ip]);
                            srv.push_room_list("UPDATE", rid);
                            srv.push_entry_game(rid);
                        }));
                    }
                }
                let rid0 = self.st.lock().unwrap().room_of(&peer);
                self.log(
                    "NCL",
                    &format!(
                        "conn#{} entry_game room {} side={} entry={} -> {}",
                        n,
                        pyopt(rid0),
                        side,
                        entry,
                        r.get("result").unwrap().py_str()
                    ),
                );
            }
            "CMD_GET_GAMERELAY" => {
                let relay = self.relay_record(local_ip);
                if let V::Map(m) = &relay {
                    for (k, v) in m {
                        r.set(&k.py_str(), v.clone());
                    }
                }
                r.set("gamerelay", relay);
                r.set("game_sycom", s(""));
                self.log(
                    "MOM",
                    &format!(
                        "conn#{} GET_GAMERELAY pid={} -> relay {}:{}",
                        n,
                        repr(req.get("pid").unwrap_or(&V::Nil)),
                        self.reply_ip(local_ip),
                        cfg.relay_port
                    ),
                );
            }
            "CMD_GET_GAMERELAY_QUALITYCHECKLIST" => {
                let relay = self.relay_record(local_ip);
                if let V::Map(m) = &relay {
                    for (k, v) in m {
                        r.set(&k.py_str(), v.clone());
                    }
                }
                r.set("quality_check_data_list", V::Arr(vec![relay]));
                r.set("quality_check_data_num", i(1));
                r.set("quality_threshold_1", i(0));
                r.set("quality_threshold_2", i(0));
                self.log("MOM", &format!("conn#{} GET_GAMERELAY_QUALITYCHECKLIST", n));
            }
            "CMD_SET_GAMERELAY_ERROR" | "CMD_SET_GAMERELAY_QUALITY" | "CMD_SET_GAMERELAY_MATCH_QUALITY" | "CMD_SET_GAMERELAY_CHECK_RES" => {
                let f: Vec<(V, V)> = match req {
                    V::Map(m) => m
                        .iter()
                        .filter(|(k, _)| !["msgid", "rqid", "client"].contains(&k.py_str().as_str()))
                        .cloned()
                        .collect(),
                    _ => vec![],
                };
                self.log("MOM", &format!("conn#{} {} fields={}", n, msgid, repr(&V::Map(f))));
            }
            "CMD_SET_ROOM_OPTION" => {
                let rid = self.st.lock().unwrap().room_of(&peer);
                self.log(
                    "MOM",
                    &format!(
                        "conn#{} SET_ROOM_OPTION room {} name={} auto_start_num={} is_anyplayers={}",
                        n,
                        pyopt(rid),
                        repr(req.get("name").unwrap_or(&V::Nil)),
                        repr(req.get("auto_start_num").unwrap_or(&V::Nil)),
                        repr(req.get("is_anyplayers").unwrap_or(&V::Nil))
                    ),
                );
            }
            "CMD_WATCH_DECIDE_GAMEENV" => {
                r.set("gametime", i(0));
                r.set("injury", s(""));
                r.set("ball_type", i(0));
                r.set("substitution", i(0));
                self.log("MOM", &format!("conn#{} WATCH_DECIDE_GAMEENV (game_env unknown -> empty)", n));
            }
            "CMD_SET_GUEST" => {
                let add = V::str_or(req.get("has_guestplayer"), "NO").to_uppercase() == "YES";
                let gi = blob_dict(req.get("guest_info"));
                let pick = |k: &str| match req.get(k) {
                    Some(v) if v.truthy() => Some(v.clone()),
                    _ => gi.get(k).filter(|v| v.truthy()).cloned(),
                };
                let rid = {
                    let mut st = self.st.lock().unwrap();
                    let rid = st.room_of(&peer);
                    match rid.and_then(|x| st.room_mut(x)) {
                        Some(rm) => {
                            if add {
                                let g = map(vec![
                                    ("name", s(&V::str_or(pick("name").as_ref(), "GUEST"))),
                                    ("is_platform_guest", s(&V::str_or(pick("is_platform_guest").as_ref(), "NO"))),
                                    ("guest_xuid", i(pick("guest_xuid").as_ref().and_then(py_int).unwrap_or(0))),
                                    ("guest_xuid_one", s(&V::str_or(pick("guest_xuid_one").as_ref(), ""))),
                                ]);
                                kv_set(&mut rm.guests, &peer, g);
                            } else {
                                kv_del(&mut rm.guests, &peer);
                            }
                            rid
                        }
                        None => None,
                    }
                };
                match rid {
                    None => r.set("result", s("ERR_NOTINROOM")),
                    Some(rid) => {
                        let ip = peer.clone();
                        after.push(Box::new(move |srv: &Server| {
                            srv.push_room_players(rid, "UPDATE", &[ip]);
                            srv.push_room_list("UPDATE", rid);
                        }));
                    }
                }
                self.log(
                    "NCL",
                    &format!(
                        "conn#{} set guest room {} {} -> {}",
                        n,
                        pyopt(rid),
                        if add { "ADD" } else { "DEL" },
                        r.get("result").unwrap().py_str()
                    ),
                );
            }
            "CMD_SET_GAMEMEMBERENV" => {
                let (rid, members) = {
                    let st = self.st.lock().unwrap();
                    let rid = st.room_of(&peer).filter(|x| st.room(*x).is_some());
                    (rid, rid.and_then(|x| st.room(x)).map(|rm| rm.members.clone()).unwrap_or_default())
                };
                let by_pid: Vec<(i64, String)> = members.iter().map(|ip| (self.pid_of(ip), ip.clone())).collect();
                let mut changed: Vec<String> = Vec::new();
                if let Some(rid) = rid {
                    let mut st = self.st.lock().unwrap();
                    if let Some(rm) = st.room_mut(rid) {
                        if let Some(V::Arr(list)) = req.get("envlist") {
                            for item in list {
                                let e = if matches!(item, V::Map(_)) { item.clone() } else { blob_dict(Some(item)) };
                                let pid = V::int_or(e.get("pid"), 0).unwrap_or(0);
                                let ip = by_pid.iter().find(|(p, _)| *p == pid).map(|(_, ip)| ip.clone());
                                let side = V::str_or(e.get("side"), "");
                                if let Some(ip) = ip {
                                    if !side.is_empty() && kv_get(&rm.sides, &ip) != Some(&side) {
                                        kv_set(&mut rm.sides, &ip, side);
                                        changed.push(ip);
                                    }
                                }
                            }
                        }
                    }
                }
                match rid {
                    None => r.set("result", s("ERR_NOTINROOM")),
                    Some(rid) if !changed.is_empty() => {
                        let ips = changed.clone();
                        after.push(Box::new(move |srv: &Server| {
                            srv.push_room_players(rid, "UPDATE", &ips);
                            srv.push_room_list("UPDATE", rid);
                        }));
                    }
                    _ => {}
                }
                self.log(
                    "NCL",
                    &format!(
                        "conn#{} set gamememberenv room {} sides changed {} -> {}",
                        n,
                        pyopt(rid),
                        changed.len(),
                        r.get("result").unwrap().py_str()
                    ),
                );
            }
            "CMD_CHANGE_GAMEPHASE" => {
                let ph = V::str_or(req.get("phase"), "");
                let rid = {
                    let mut st = self.st.lock().unwrap();
                    let rid = st.room_of(&peer);
                    match rid.and_then(|x| st.room_mut(x)) {
                        Some(rm) if !ph.is_empty() => {
                            rm.phase = Some(ph.clone());
                            rid
                        }
                        _ => None,
                    }
                };
                if let Some(rid) = rid {
                    let ph2 = ph.clone();
                    after.push(Box::new(move |srv: &Server| {
                        srv.push_roomstate(rid, &ph2);
                        srv.push_room_list("UPDATE", rid);
                    }));
                }
                let rid0 = self.st.lock().unwrap().room_of(&peer);
                self.log(
                    "NCL",
                    &format!(
                        "conn#{} room {} phase -> {} (gtimer={})",
                        n,
                        pyopt(rid0),
                        repr(&s(&ph)),
                        repr(req.get("gtimer").unwrap_or(&V::Nil))
                    ),
                );
            }
            "CMD_JOIN_ROOM_NTL" => {
                let room_id = V::int_or(req.get("room_id"), 0).unwrap_or(0);
                let (exists, full, owner) = {
                    let mut st = self.st.lock().unwrap();
                    let info = st.room(room_id).map(|rm| (rm.members.contains(&peer), rm.members.len() as i64, rm.max_players));
                    match info {
                        None => (false, false, None),
                        Some((is_member, cnt, maxp)) => {
                            let maxp = if maxp == 0 { 2 } else { maxp };
                            if !is_member && cnt >= maxp {
                                (true, true, st.room(room_id).map(|rm| rm.owner.clone()))
                            } else {
                                if !is_member {
                                    st.leave_room(&peer);
                                    if let Some(rm) = st.room_mut(room_id) {
                                        rm.members.push(peer.clone());
                                        rm.entries.clear();
                                    }
                                    kv_set(&mut st.room_of, &peer, room_id);
                                }
                                (true, false, st.room(room_id).map(|rm| rm.owner.clone()))
                            }
                        }
                    }
                };
                if !exists {
                    r.set("result", s("ERR_ROOMNOTFOUND"));
                } else if full {
                    r.set("result", s("ERR_ROOMISFULL"));
                } else {
                    r.set("room_owner", self.room_member_record(&owner.unwrap_or_default(), 0, true));
                    r.set("room_stat", s("WAIT"));
                    self.mark_in_room(n, true);
                    let ip = peer.clone();
                    after.push(Box::new(move |srv: &Server| {
                        srv.push_room_players(room_id, "ADD", &[ip]);
                        srv.push_room_list("UPDATE", room_id);
                    }));
                }
                self.log(
                    "NCL",
                    &format!("conn#{} {} join room {} -> {}", n, peer, room_id, r.get("result").unwrap().py_str()),
                );
            }
            "CMD_REQWATCHL_ROOMPLAYERLIST_NTL" => {
                let (rid, members, owner) = {
                    let st = self.st.lock().unwrap();
                    let own = st.room_of(&peer);
                    let rid = match req.get("room_id") {
                        Some(v) if v.truthy() => py_int(v).or(own),
                        _ => own,
                    }
                    .unwrap_or(0);
                    let rm = st.room(rid);
                    (rid, rm.map(|x| x.members.clone()).unwrap_or_default(), rm.map(|x| x.owner.clone()))
                };
                let data: Vec<V> = members
                    .iter()
                    .enumerate()
                    .map(|(k, ip)| self.room_member_record(ip, k, owner.as_deref() == Some(ip)))
                    .collect();
                let names: Vec<String> = data
                    .iter()
                    .map(|d| format!("({}, {})", d.get("pid").unwrap().py_str(), repr(d.get("name").unwrap())))
                    .collect();
                r.set("list_type", s("ADD"));
                r.set("list_num", i(data.len() as i64));
                r.set("list_key_name", s("pid"));
                r.set("list_data", V::Arr(data));
                self.subscribe(n, &msgid, &rqid, vec![("room_id", i(rid))]);
                self.log("NCL", &format!("conn#{} room {} players: [{}]", n, rid, names.join(", ")));
            }
            "CMD_LEAVE_ROOM" => {
                let ip = peer.clone();
                after.push(Box::new(move |srv: &Server| srv.drop_from_room(&ip)));
                if let Some(sess) = self.session(n) {
                    kv_del(&mut sess.subs.lock().unwrap(), "CMD_REQWATCHL_ROOMPLAYERLIST_NTL");
                    sess.in_room.store(false, Ordering::Relaxed);
                }
                self.log(
                    "NCL",
                    &format!("conn#{} {} left room (error_code={})", n, peer, repr(req.get("error_code").unwrap_or(&V::Nil))),
                );
            }
            "CMD_GET_MANNER_WARN" => r.set("warn_kind", i(0)),
            "CMD_START_MATCHING" => {
                let pid = V::str_or(req.get("pid"), "");
                let qlen = {
                    let mut st = self.st.lock().unwrap();
                    st.match_queue.retain(|(p, _)| *p != pid);
                    st.match_queue.push((pid.clone(), req.clone()));
                    st.match_queue.len()
                };
                self.log(
                    "NCL",
                    &format!(
                        "conn#{} matching queue: pid={} order={} (type={})",
                        n,
                        repr(&s(&pid)),
                        qlen,
                        repr(req.get("matching_type").unwrap_or(&V::Nil))
                    ),
                );
            }
            "CMD_WATCH_MATCHING" => {
                let q = self.st.lock().unwrap().match_queue.clone();
                let mut members: Vec<V> = Vec::new();
                if cfg.pairing && q.len() >= 2 {
                    for (pid, src) in q.iter().take(2) {
                        let pname = match src.get("pname") {
                            Some(v) if v.truthy() => v.clone(),
                            _ => s(pid),
                        };
                        let mut m = map(vec![("pid", s(pid)), ("pname", pname)]);
                        for k in [
                            "host_addr", "reflexive_addr", "relayed_addr", "ntl_nat_type", "has_guestplayer", "xsession_info",
                            "xnkid_ab", "xnkey_ab", "ina", "ina_online", "port_online", "ab_enet", "ab_online", "xuid",
                        ] {
                            if let Some(v) = src.get(k) {
                                m.set(k, v.clone());
                            }
                        }
                        members.push(m);
                    }
                }
                r.set("player_num", i(members.len() as i64));
                r.set("member", V::Arr(members.iter().map(|m| V::Bin(crate::msgpack::packb(m))).collect()));
                r.set("matching_order", i(0));
                r.set("is_owner", i(if members.is_empty() { 0 } else { 1 }));
                if !members.is_empty() {
                    self.log("NCL", &format!("conn#{} MATCH! handing out {} member(s)", n, members.len()));
                }
            }
            "CMD_CANCEL_MATCHING" => {
                let pid = V::str_or(req.get("pid"), "");
                self.st.lock().unwrap().match_queue.retain(|(p, _)| *p != pid);
                self.log("NCL", &format!("conn#{} matching cancelled pid={}", n, repr(&s(&pid))));
            }
            "CMD_GET_GAME_TEAM_LIST" => {
                r.set("team_count", i(0));
                r.set("team_list", V::Arr(vec![]));
            }
            "CMD_DISCONNECT" => {
                self.log(
                    "NCL",
                    &format!(
                        "conn#{} client sent CMD_DISCONNECT (logoutstat={})",
                        n,
                        repr(req.get("logoutstat").unwrap_or(&V::Nil))
                    ),
                );
                return (None, after);
            }
            _ => {}
        }
        (Some(r), after)
    }

    // ---------------- TCP (ncl)
    fn handle_frame(&self, sess: &Arc<Session>, frame: &[u8], peer: &str, local_ip: &Option<String>, stream: &TcpStream) {
        let n = sess.n;
        let f = match frame_decode(frame) {
            Ok(f) => f,
            Err(e) => {
                self.log("NCL", &format!("conn#{} bad frame: {}\n{}", n, e, self.lg.hexdump(frame)));
                return;
            }
        };
        self.log(
            "NCL",
            &format!(
                "conn#{} << cmd=0x{:02x} ({}) len={} seq={} md5={}\n{}",
                n,
                f.cmd,
                ncl::cmd_name(f.cmd),
                f.length,
                f.seq,
                if f.md5_ok { "ok".to_string() } else { format!("BAD({}!={})", f.md5_wire, f.md5_calc) },
                self.lg.hexdump(&f.plain)
            ),
        );
        let (req, enc) = match payload_decode(&f.payload) {
            Ok((v, _)) => (v, "blowfish"),
            Err(e1) => match crate::msgpack::unpackb(&f.payload, 9) {
                Ok((v, _)) if f.payload.len() >= 9 => {
                    self.log("NCL", &format!("conn#{} payload not encrypted ({}), parsed as plain", n, e1.0));
                    (v, "plain")
                }
                Ok(_) | Err(_) => {
                    self.log("NCL", &format!("conn#{} cannot decode payload: {}", n, e1.0));
                    return;
                }
            },
        };
        if !matches!(req, V::Map(_)) {
            self.log("NCL", &format!("conn#{} payload is not a map: {}", n, repr(&req)));
            return;
        }
        self.log("NCL", &format!("conn#{} REQUEST [{}] {}", n, enc, repr(&req)));
        if req.get("msgid").map(|m| m.py_str()).as_deref() == Some("CMD_SEND_GAME_RESULT") {
            let keys = [
                "error_code", "communication_time", "receive_idle_time", "match_time", "match_hz_min", "match_hz_mean",
                "match_hz_variance", "input_delay_buffer_fatal_cond_determn_time_max",
                "match_stop_count_buffer_empty_in_mc_active", "match_stop_count_self_buffer_empty_in_mc_active",
                "input_delay_in_mc_active_mean", "input_delay_in_mc_active_max", "executed_command_count",
                "transport_rtt_mean", "rx_packet_loss_rate_mean", "abnormalend_reason",
            ];
            let parts: Vec<String> =
                keys.iter().filter_map(|k| req.get(k).map(|v| format!("{}={}", k, v.py_str()))).collect();
            self.log("MATCH", &format!("conn#{} {} {}", n, peer, parts.join(" ")));
        }
        *sess.cur_seq.lock().unwrap() = f.seq;
        let (resp, after) = self.build_response(&req, n, peer, local_ip);
        let mut resp = match resp {
            Some(r) => r,
            None => {
                self.log(
                    "NCL",
                    &format!("conn#{} no response for {}", n, repr(req.get("msgid").unwrap_or(&V::Nil))),
                );
                self.run_after(after);
                return;
            }
        };
        for note in schema::coerce(&mut resp) {
            self.log("NCL", &format!("conn#{} schema: {}", n, note));
        }
        let mut seq = f.seq;
        match self.cfg.reply_seq_mode.as_str() {
            "plus1" => seq = seq.wrapping_add(1),
            "plus2" => seq = seq.wrapping_add(2),
            "plus3" => seq = seq.wrapping_add(3),
            m if m.starts_with("fixed:") => seq = m[6..].parse().unwrap_or(seq),
            _ => {}
        }
        if let Some(V::Int(q)) = resp.get("rqid").cloned() {
            match self.cfg.reply_rqid_mode.as_str() {
                "plus1" => resp.set("rqid", i(q + 1)),
                m if m.starts_with("fixed:") => resp.set("rqid", i(m[6..].parse().unwrap_or(q))),
                _ => {}
            }
        }
        self.log("NCL", &format!("conn#{} RESPONSE {}", n, repr(&resp)));
        let pl = payload_encode(&resp, enc == "blowfish");
        if pl.len() > ncl::MAX_PAYLOAD {
            self.log(
                "NCL",
                &format!("conn#{} WARNING: payload {}B > 0x400, client will reject it (trim the reply)", n, pl.len()),
            );
        }
        let out = match frame_encode(f.cmd, seq, &pl) {
            Ok(o) => o,
            Err(e) => {
                self.log("NCL", &format!("conn#{} cannot encode response: {}", n, e));
                return;
            }
        };
        if self.cfg.reply_delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.cfg.reply_delay_ms));
        }
        sess.send_raw(self, &out);
        self.log(
            "NCL",
            &format!("conn#{} >> sent {}B (cmd=0x{:02x})\n{}", n, out.len(), f.cmd, self.lg.hexdump(&out)),
        );
        self.run_after(after);
        if self.cfg.close_after_reply {
            self.log("NCL", &format!("conn#{} closing after reply (test knob)", n));
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }

    fn run_after(&self, after: Vec<Action>) {
        for a in after {
            a(self);
        }
    }

    fn serve_conn(self: &Arc<Self>, label: &str, mut conn: TcpStream, addr: SocketAddr) {
        let n = self.conn_n.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = conn.set_nodelay(true);
        let _ = conn.set_read_timeout(Some(Duration::from_secs(600)));
        let local_ip = conn.local_addr().ok().map(|a| a.ip().to_string());
        let peer = addr.ip().to_string();
        self.log("NCL", &format!("{} conn#{} from {}:{}", label, n, peer, addr.port()));
        let sess = Arc::new(Session {
            n,
            ip: peer.clone(),
            stream: Mutex::new(conn.try_clone().expect("clone")),
            subs: Mutex::new(Vec::new()),
            cur_seq: Mutex::new(1),
            alive: AtomicBool::new(true),
            in_room: AtomicBool::new(false),
        });
        self.st.lock().unwrap().sessions.push(sess.clone());
        let mut buf: Vec<u8> = Vec::new();
        let mut total = 0usize;
        let mut chunk = vec![0u8; 65536];
        loop {
            while let Some(ln) = peek_length(&buf) {
                if buf.len() < 24 + ln {
                    break;
                }
                let frame: Vec<u8> = buf.drain(..24 + ln).collect();
                total += frame.len();
                self.handle_frame(&sess, &frame, &peer, &local_ip, &conn);
            }
            match conn.read(&mut chunk) {
                Ok(0) => break,
                Ok(k) => buf.extend_from_slice(&chunk[..k]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                    self.log("NCL", &format!("conn#{} idle timeout", n));
                    break;
                }
                Err(e) => {
                    self.log("NCL", &format!("conn#{} reset: {:?}", n, e));
                    break;
                }
            }
        }
        sess.alive.store(false, Ordering::Relaxed);
        self.st.lock().unwrap().sessions.retain(|x| x.n != n);
        if sess.in_room.load(Ordering::Relaxed) {
            self.drop_from_room(&peer);
        }
        let _ = conn.shutdown(std::net::Shutdown::Both);
        self.log("NCL", &format!("conn#{} closed ({}B)", n, total));
    }

    pub fn start_tcp(self: &Arc<Self>, label: &'static str, port: u16) -> std::io::Result<()> {
        let l = bind_tcp(port)?;
        self.log("NCL", &format!("{} listening on :{}", label, port));
        let me = self.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                match c {
                    Ok(conn) => {
                        let me2 = me.clone();
                        let addr = conn.peer_addr().unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
                        std::thread::spawn(move || me2.serve_conn(label, conn, addr));
                    }
                    Err(_) => continue,
                }
            }
        });
        Ok(())
    }

    // ---------------- UDP gate (log + reply to complete frames)
    pub fn start_udp(self: &Arc<Self>, port: u16) -> std::io::Result<()> {
        let sk = UdpSocket::bind(("0.0.0.0", port))?;
        self.log("UDP", &format!("listening on :{}", port));
        let me = self.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                let (k, addr) = match sk.recv_from(&mut buf) {
                    Ok(x) => x,
                    Err(_) => continue,
                };
                let data = &buf[..k];
                me.log("UDP", &format!("{}:{} {}B\n{}", addr.ip(), addr.port(), k, me.lg.hexdump(data)));
                if let Ok(f) = frame_decode(data) {
                    if let Ok((req, _)) = payload_decode(&f.payload) {
                        me.log("UDP", &format!("decoded cmd=0x{:02x} {}", f.cmd, repr(&req)));
                        if let (Some(mut resp), _) = me.build_response(&req, 0, "0.0.0.0", &None) {
                            schema::coerce(&mut resp);
                            if let Ok(out) = frame_encode(f.cmd, f.seq, &payload_encode(&resp, true)) {
                                let _ = sk.send_to(&out, addr);
                                me.log("UDP", &format!("-> {}B to {}:{}", out.len(), addr.ip(), addr.port()));
                            }
                        }
                    }
                }
            }
        });
        Ok(())
    }

    // ---------------- HTTP
    pub fn start_http(self: &Arc<Self>, port: u16) -> std::io::Result<()> {
        let l = bind_tcp(port)?;
        self.log("HTTP", &format!("listening on :{}", port));
        let me = self.clone();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let me2 = me.clone();
                std::thread::spawn(move || me2.http_conn(c));
            }
        });
        Ok(())
    }

    fn http_respond(conn: &mut TcpStream, code: u16, body: &[u8], ctype: &str) {
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            code,
            if code == 200 { "OK" } else { "ERR" },
            ctype,
            body.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(body);
        let _ = conn.write_all(&out);
    }

    fn http_conn(&self, mut conn: TcpStream) {
        let _ = conn.set_read_timeout(Some(Duration::from_secs(30)));
        let client = conn.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
        let mut head: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        let pos = loop {
            if let Some(p) = find(&head, b"\r\n\r\n") {
                break p;
            }
            match conn.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(k) => head.extend_from_slice(&chunk[..k]),
            }
            if head.len() > 1 << 20 {
                return;
            }
        };
        let header: String = head[..pos].iter().map(|&b| b as char).collect();
        let mut body = head[pos + 4..].to_vec();
        let mut lines = header.split("\r\n");
        let reqline = lines.next().unwrap_or("");
        let mut clen = 0usize;
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    clen = v.trim().parse().unwrap_or(0);
                }
            }
        }
        while body.len() < clen {
            match conn.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(k) => body.extend_from_slice(&chunk[..k]),
            }
        }
        let mut parts = reqline.splitn(3, ' ');
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("/").to_string();
        self.log("HTTP", &format!("{} {} from {}", method, path, client));
        if !body.is_empty() {
            self.log("HTTP", &format!("    body {}B:\n{}", body.len(), self.lg.hexdump(&body)));
        }
        let p = path.to_lowercase();
        let utype = url_type_for_path(&path);
        if let Some(u) = utype {
            self.log("HTTP", &format!("    URL type {}", u));
        }
        let form = parse_form(&body);
        let fget = |k: &str| form.iter().rev().find(|(a, _)| a == k).map(|(_, b)| b.clone());
        if fget("msgid").map(|m| m.starts_with("CMD_")).unwrap_or(false) {
            let msgid = fget("msgid").unwrap();
            let rqid: i64 = fget("rqid").and_then(|x| x.parse().ok()).unwrap_or(0);
            let mut reply = serde_json::Map::new();
            reply.insert("msgid".into(), msgid.clone().into());
            reply.insert("rqid".into(), rqid.into());
            reply.insert("result".into(), SUCCESS.into());
            for (k, v) in schema::http_defaults(&msgid) {
                reply.entry(k).or_insert(v);
            }
            let mut keys: Vec<String> = form.iter().map(|(a, _)| a.clone()).collect();
            keys.sort();
            keys.dedup();
            self.log("HTTP", &format!("ncl HTTP command {} fields={:?} -> NOERR", msgid, keys));
            Self::http_respond(&mut conn, 200, serde_json::Value::Object(reply).to_string().as_bytes(), "application/json");
        } else if fget("konami_id").is_some() || (utype == Some("GAMEID_AUTH") && fget("msgid").map(|m| m.is_empty()).unwrap_or(true)) {
            let kid = fget("konami_id").unwrap_or_else(|| "lan".into());
            let kid = if kid.trim().is_empty() { "lan".to_string() } else { kid.trim().to_string() };
            let mut crc = flate2::Crc::new();
            crc.update(kid.as_bytes());
            let gid = format!("{}", 100000 + (crc.sum() as u64 % 900000));
            let text = format!("1\n{}\n{}\nLAN{}\n", gid, kid, gid);
            self.log(
                "HTTP",
                &format!("KONAMI ID login '{}' (type={}) -> accepted as {}", kid, fget("type").unwrap_or("None".into()), gid),
            );
            Self::http_respond(&mut conn, 200, text.as_bytes(), "text/plain");
        } else if matches!(utype, Some("EULA_PES") | Some("EULA_MYCLUB") | Some("EULA_STORE")) {
            let mut text = EULA_TEXT.to_string();
            if let Ok(b) = std::fs::read(self.cfg.base.join("eula.txt")) {
                text = String::from_utf8_lossy(&b).into_owned();
            }
            let text = text.replace("\r\n", "\n").replace('\r', "\n");
            let mut lines: Vec<String> = text
                .trim_end_matches('\n')
                .split('\n')
                .map(|l| if l.trim().is_empty() { " ".to_string() } else { l.to_string() })
                .collect();
            let mut k = 0;
            while lines.len() < EULA_MIN_LINES {
                k += 1;
                let len = lines.len();
                lines.push(if k % 2 == 1 { "-".into() } else { format!("(LAN server terms, line {})", len) });
            }
            let mut b = (lines.join("\n") + "\n").into_bytes();
            b.push(0);
            self.log("HTTP", &format!("-> 200 {} text ({}B)", utype.unwrap(), b.len()));
            Self::http_respond(&mut conn, 200, &b, "text/plain; charset=utf-8");
        } else if p.contains("gateinfo") || p.ends_with("/gi.php") {
            let resp = match std::fs::read(self.cfg.base.join("gateinfo.json")) {
                Ok(b) => b,
                Err(_) => {
                    // the Python server fills its advertised IP here
                    serde_json::json!({"code": 0, "data": {
                        "gate": [{"ip": self.cfg.advertise_ip, "port": 10000}],
                        "stun": [{"ip": self.cfg.advertise_ip, "port": 3478}],
                        "version": "1"}})
                    .to_string()
                    .into_bytes()
                }
            };
            self.log("HTTP", &format!("-> 200 gateinfo ({}B)", resp.len()));
            Self::http_respond(&mut conn, 200, &resp, "application/json");
        } else if p.contains("/info/") && p.ends_with(".txt") {
            let b = serde_json::json!({"version": "1.0", "result": 0}).to_string();
            self.log("HTTP", &format!("-> 200 info txt ({}B)", b.len()));
            Self::http_respond(&mut conn, 200, b.as_bytes(), "text/plain");
        } else if p.contains("get_save_url") || p.ends_with("/save.php") {
            self.log("HTTP", "-> 200 save url (empty)");
            Self::http_respond(&mut conn, 200, b"", "text/plain");
        } else {
            self.log("HTTP", "-> 200 generic");
            Self::http_respond(&mut conn, 200, b"ok", "text/plain");
        }
    }

    // ---------------- STUN
    pub fn start_stun(self: &Arc<Self>, port: u16) -> std::io::Result<()> {
        let sk = UdpSocket::bind(("0.0.0.0", port))?;
        self.log("STUN", &format!("listening on :{}", port));
        let me = self.clone();
        let local_ip = self.cfg.advertise_ip.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                let (k, addr) = match sk.recv_from(&mut buf) {
                    Ok(x) => x,
                    Err(_) => continue,
                };
                let data = &buf[..k];
                let src_ip = match addr.ip() {
                    std::net::IpAddr::V4(v) => v,
                    _ => continue,
                };
                let lip: std::net::Ipv4Addr = local_ip.parse().unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
                let reply = stun_reply(data, src_ip, addr.port(), lip, port);
                if let Some(rp) = &reply {
                    let _ = sk.send_to(rp, addr);
                }
                me.log("STUN", &format!("{}:{} recv {}B:\n{}", addr.ip(), addr.port(), k, me.lg.hexdump(data)));
                match reply {
                    Some(rp) => me.log(
                        "STUN",
                        &format!("-> {}:{} binding response {}B (mapped {}:{})", addr.ip(), addr.port(), rp.len(), addr.ip(), addr.port()),
                    ),
                    None => me.log("STUN", "-> ignored (not a binding request)"),
                }
            }
        });
        Ok(())
    }

    /// TCP probe on the relay port: only logs (the relay itself is UDP).
    pub fn start_relay_probe(self: &Arc<Self>, port: u16) -> std::io::Result<()> {
        let l = bind_tcp(port)?;
        self.log("RELAY", &format!("probe listening TCP :{}", port));
        let me = self.clone();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let a = c.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                me.log("RELAY", &format!("TCP connect from {}", a));
            }
        });
        Ok(())
    }

    /// Start every listener (relay UDP is separate).
    pub fn start_all(self: &Arc<Self>) -> Result<(), String> {
        let c = &self.cfg;
        self.log("MAIN", &format!("=== pes17 server starting (build {}) ===", BUILD));
        self.log("MAIN", &format!("advertised LAN IP: {}", c.advertise_ip));
        self.log(
            "MAIN",
            &format!(
                "gate :{}  account :{}  menu :{}  stun :{}  http :{}",
                c.gate_port, c.account_port, c.menu_port, c.stun_port, c.http_port
            ),
        );
        let e = |what: &str, port: u16, r: std::io::Result<()>| r.map_err(|x| format!("{} port {}: {}", what, port, x));
        e("HTTP", c.http_port, self.start_http(c.http_port))?;
        e("GATE", c.gate_port, self.start_tcp("GATE", c.gate_port))?;
        e("ACCOUNT", c.account_port, self.start_tcp("ACCOUNT", c.account_port))?;
        e("MENU", c.menu_port, self.start_tcp("MENU", c.menu_port))?;
        e("STUN", c.stun_port, self.start_stun(c.stun_port))?;
        e("UDP gate", c.gate_port, self.start_udp(c.gate_port))?;
        let _ = self.start_relay_probe(c.relay_port);
        Ok(())
    }
}

fn pyopt(x: Option<i64>) -> String {
    x.map(|v| v.to_string()).unwrap_or_else(|| "None".into())
}

fn bind_tcp(port: u16) -> std::io::Result<TcpListener> {
    let s2 = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    #[cfg(not(windows))]
    s2.set_reuse_address(true)?;
    s2.bind(&SocketAddr::from(([0, 0, 0, 0], port)).into())?;
    s2.listen(32)?;
    Ok(s2.into())
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn url_type_for_path(path: &str) -> Option<&'static str> {
    let p = path.split('?').next().unwrap_or("").trim_matches('/');
    let parts: Vec<&str> = p.split('/').collect();
    if parts.len() == 2 && parts[0] == "u" {
        return parts[1].parse::<usize>().ok().and_then(|k| URL_TYPES.get(k).copied());
    }
    None
}

fn url_decode(t: &str) -> String {
    let b = t.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut k = 0;
    while k < b.len() {
        match b[k] {
            b'+' => out.push(b' '),
            b'%' if k + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[k + 1..k + 3]).unwrap_or("zz"), 16) {
                    Ok(v) => {
                        out.push(v);
                        k += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        k += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// x-www-form-urlencoded -> pairs (Python parse_qsl, keep_blank_values)
fn parse_form(body: &[u8]) -> Vec<(String, String)> {
    let text: String = body.iter().map(|&b| b as char).collect();
    if !text.contains('=') || text.trim_start().starts_with('{') || text.trim_start().starts_with("req=") {
        return vec![];
    }
    text.split(['&', ';'])
        .filter(|x| !x.is_empty())
        .filter_map(|kv| kv.split_once('=').map(|(k, v)| (url_decode(k), url_decode(v))))
        .collect()
}

fn describe_sockaddr(a: &V) -> String {
    use base64::Engine;
    let raw = a.get("sa_data").map(|v| v.py_str()).unwrap_or_default();
    match base64::engine::general_purpose::STANDARD.decode(raw.as_bytes()) {
        Ok(r) if r.len() >= 8 => {
            format!("{}.{}.{}.{}:{}", r[4], r[5], r[6], r[7], u16::from_be_bytes([r[0], r[1]]))
        }
        _ => repr(a),
    }
}

const MAGIC: u32 = 0x2112A442;
const CHANGED_PORT: u16 = 3479;

/// STUN Binding response (RFC 3489 + 5389 layouts) + echo of NTL attributes 0x9090/0x9091/0x0026.
pub fn stun_reply(data: &[u8], src: std::net::Ipv4Addr, sport: u16, lip: std::net::Ipv4Addr, lport: u16) -> Option<Vec<u8>> {
    if data.len() < 20 {
        return None;
    }
    let mtype = u16::from_be_bytes([data[0], data[1]]);
    let mlen = u16::from_be_bytes([data[2], data[3]]) as usize;
    if mlen % 4 != 0 || 20 + mlen != data.len() || mtype != 1 {
        return None;
    }
    let cookie = &data[4..8];
    let is5389 = cookie == MAGIC.to_be_bytes();
    let hdr = data[4..20].to_vec();
    let ip4 = src.octets();
    let attr_mapped = |t: u16, ip: [u8; 4], port: u16| {
        let mut v = Vec::new();
        v.extend_from_slice(&t.to_be_bytes());
        v.extend_from_slice(&8u16.to_be_bytes());
        v.extend_from_slice(&[0, 1]);
        v.extend_from_slice(&port.to_be_bytes());
        v.extend_from_slice(&ip);
        v
    };
    let mut body = Vec::new();
    body.extend(attr_mapped(0x0001, ip4, sport));
    body.extend(attr_mapped(0x0004, lip.octets(), lport));
    body.extend(attr_mapped(0x0005, lip.octets(), CHANGED_PORT));
    let xk: [u8; 4] = if is5389 { MAGIC.to_be_bytes() } else { [hdr[0], hdr[1], hdr[2], hdr[3]] };
    let xip: Vec<u8> = ip4.iter().zip(xk.iter()).map(|(a, b)| a ^ b).collect();
    body.extend_from_slice(&0x0020u16.to_be_bytes());
    body.extend_from_slice(&8u16.to_be_bytes());
    body.extend_from_slice(&[0, 1]);
    body.extend_from_slice(&(sport ^ (MAGIC >> 16) as u16).to_be_bytes());
    body.extend_from_slice(&xip);
    let sw = b"NTL 1.8.4b-Windows";
    body.extend_from_slice(&0x8022u16.to_be_bytes());
    body.extend_from_slice(&(sw.len() as u16).to_be_bytes());
    body.extend_from_slice(sw);
    body.resize(body.len() + (4 - sw.len() % 4) % 4, 0);
    // echo NTL attributes
    let mut o = 20;
    let end = data.len().min(20 + mlen);
    while o + 4 <= end {
        let t = u16::from_be_bytes([data[o], data[o + 1]]);
        let ln = u16::from_be_bytes([data[o + 2], data[o + 3]]) as usize;
        let v = &data[o + 4..(o + 4 + ln).min(data.len())];
        let pad = (4 - ln % 4) % 4;
        if [0x9090u16, 0x9091, 0x0026].contains(&t) {
            body.extend_from_slice(&t.to_be_bytes());
            body.extend_from_slice(&(ln as u16).to_be_bytes());
            body.extend_from_slice(v);
            body.resize(body.len() + pad, 0);
        }
        o += 4 + ln + pad;
    }
    let mut out = Vec::with_capacity(20 + body.len());
    out.extend_from_slice(&0x0101u16.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&body);
    Some(out)
}

pub fn now_instant() -> Instant {
    Instant::now()
}
