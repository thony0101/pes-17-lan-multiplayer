//! kps_relay (Rust): drop-in for relay/kps_relay.py.
//!   kps_relay [--port 10010] [--host 0.0.0.0] [--verbose] [--trace]
//!   kps_relay --replay-captures          36 real KX captures must be accepted
//!   kps_relay --replay-events FILE       diff-test driver (tests/diff_relay.py)
use pes17::relay::Relay;
use pes17::secure::{self as sec};
use std::io::{BufRead, Write};


const CAPTURES: [&str; 4] = [
    "CA8215F4722ED5 E4C255B4326E95 C78413F27428D3 C18017F6702CD7 E3CC5BBA3C609B DC8215F4722ED5 EEC255B4326E95 E8C255B4326E95 F9C057B6306C97 DA8215F4722ED5",
    "FB2869DB0721AB E53475C71B3DB7 C03E7FCD1137BD E23E7FCD1137BD CC3677C5193FB5 CE3677C5193FB5 FF2869DB0721AB D82E6FDD0127AD E92C6DDF0325AF FB2869DB0721AB",
    "EBE75A4DCF4BD1 E6FF4255D753C9 C0E75A4DCF4BD1 E2E75A4DCF4BD1 ECEF5245C743D9 DDEF5245C743D9 EFEF5245C743D9 C8E75A4DCF4BD1 EAE75A4DCF4BD1 DBE75A4DCF4BD1",
    "C43A912A5A586D C63A912A5A586D E03A912A5A586D E23A912A5A586D CC2A813A4A487D DE2A813A4A487D",
];

fn replay_captures(outer: Vec<u8>, fb0: u8) -> bool {
    let mut relay = Relay::new(outer, fb0, None);
    let mut ok = true;
    for (a, text) in CAPTURES.iter().enumerate() {
        for (idx, h) in text.split_whitespace().enumerate() {
            let addr = format!("{}:{}", a, idx);
            let wire = sec::hex_decode(h).unwrap();
            let rep = relay.handle(&addr, &wire, 0);
            let ready = relay.peers.iter().any(|p| p.addr == addr && p.ready);
            if rep.is_empty() || !ready {
                ok = false;
                println!("{} {} REJECTED", a, h);
            }
        }
    }
    println!("--replay-captures: {}", if ok { "36/36 ACCEPTED" } else { "FAILED" });
    ok
}

/// Lines: "IN <addr> <now_ms> <hex>" | "TICK <now_ms>".  Prints per event: "EV n", "OUT addr hex", "LOG text".
fn replay_events(path: &str, outer: Vec<u8>, fb0: u8) {
    let logs = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    let l2 = logs.clone();
    let mut relay = Relay::new(outer, fb0, Some(Box::new(move |s| l2.borrow_mut().push(s))));
    let f = std::io::BufReader::new(std::fs::File::open(path).expect("events file"));
    let stdout = std::io::stdout();
    let mut o = stdout.lock();
    for (n, line) in f.lines().enumerate() {
        let line = line.unwrap();
        let parts: Vec<&str> = line.split_whitespace().collect();
        let outs = match parts.as_slice() {
            ["IN", addr, now, hexd] => relay.handle(addr, &sec::hex_decode(hexd).unwrap(), now.parse().unwrap()),
            ["IN", addr, now] => relay.handle(addr, &[], now.parse().unwrap()),
            ["TICK", now] => relay.tick(now.parse().unwrap()),
            _ => continue,
        };
        writeln!(o, "EV {}", n).unwrap();
        for s in logs.borrow_mut().drain(..) {
            writeln!(o, "LOG {}", s).unwrap();
        }
        for (a, w) in outs {
            writeln!(o, "OUT {} {}", a, sec::hex(&w)).unwrap();
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let get = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let has = |name: &str| args.iter().any(|a| a == name);
    let outer = match get("--outer-key") {
        Some(h) => sec::hex_decode(&h).expect("--outer-key hex"),
        None => sec::proven_outer_key(),
    };
    let fb0 = get("--fb0").map(|h| u8::from_str_radix(&h, 16).expect("--fb0")).unwrap_or(sec::FEEDBACK0);
    if has("--replay-captures") {
        std::process::exit(if replay_captures(outer, fb0) { 0 } else { 1 });
    }
    if let Some(p) = get("--replay-events") {
        replay_events(&p, outer, fb0);
        return;
    }
    let port: u16 = get("--port").map(|p| p.parse().expect("--port")).unwrap_or(10010);
    let host = get("--host").unwrap_or_else(|| "0.0.0.0".into());
    if let Err(e) = pes17::relay_udp::serve(&host, port, has("--verbose") || has("--trace"), outer, fb0, Box::new(std::io::stdout())) {
        eprintln!("{}", e);
        std::process::exit(1);
    }
}
