//! "PES2017 LAN.exe": one-click LAN play (port of lan_app/pes17_lan_app.py), all Rust.
//! Put it next to PES2017.exe on every PC and run it.
//!   HOST: this PC runs the server + game relay, then the game starts.
//!   JOIN: finds the host on the network by itself, then the game starts.
//! Command line (optional): --host [--hostip A.B.C.D] | --join [--ip A.B.C.D] [--no-game] [--dir GAMEDIR]
use pes17::server::{Config, Logger, Server};
use std::io::{BufRead, Write};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

const APP: &str = "PES2017 LAN";
const VERSION: &str = "2.1 (2026-12-02, Rust)";
const DISCOVERY_PORT: u16 = 10098;
const ASK: &[u8] = b"PES17LAN?1";
const ANSWER: &[u8] = b"PES17LAN!1";
const TCP_PORTS: &str = "8080,10000-10002,10010";
const UDP_PORTS: &str = "3478,10000,10010,10098,5730-5739";
const DINPUT8: &[u8] = include_bytes!("../dinput8.dll");
const LAN_INI: &str = include_str!("../lan.ini");

fn say(s: &str) {
    println!("{}", s);
    let _ = std::io::stdout().flush();
}

fn read_line(prompt: &str) -> Option<String> {
    print!("{}", prompt);
    let _ = std::io::stdout().flush();
    let mut l = String::new();
    match std::io::stdin().lock().read_line(&mut l) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(l.trim().to_string()),
    }
}

fn pause_exit(code: i32) -> ! {
    let _ = read_line("\nPress Enter to close...");
    std::process::exit(code)
}

#[cfg(windows)]
fn no_window(c: &mut Command) -> &mut Command {
    use std::os::windows::process::CommandExt;
    c.creation_flags(0x0800_0000) // CREATE_NO_WINDOW
}
#[cfg(not(windows))]
fn no_window(c: &mut Command) -> &mut Command {
    c
}

#[cfg(windows)]
fn disable_quickedit() {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n: u32) -> isize;
        fn GetConsoleMode(h: isize, m: *mut u32) -> i32;
        fn SetConsoleMode(h: isize, m: u32) -> i32;
    }
    unsafe {
        let h = GetStdHandle((-10i32) as u32);
        let mut m = 0u32;
        if GetConsoleMode(h, &mut m) != 0 {
            SetConsoleMode(h, (m & !0x40) | 0x80);
        }
    }
}
#[cfg(not(windows))]
fn disable_quickedit() {}

// ------------------------------------------------------------ game folder
fn ensure_patch(dir: &Path) -> std::io::Result<()> {
    let dst = dir.join("dinput8.dll");
    if let Ok(cur) = std::fs::read(&dst) {
        if cur == DINPUT8 {
            return Ok(());
        }
        let bak = dir.join("dinput8.dll.bak-lanapp");
        if !bak.exists() {
            std::fs::rename(&dst, &bak)?;
            say("Saved your old dinput8.dll as dinput8.dll.bak-lanapp");
        }
    }
    std::fs::write(&dst, DINPUT8)?;
    say("Installed the LAN patch (dinput8.dll).");
    Ok(())
}

fn set_lan_host(dir: &Path, ip: &str) -> std::io::Result<()> {
    let path = dir.join("lan.ini");
    let text = match std::fs::read(&path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => LAN_INI.to_string(),
    };
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let is_key = |l: &str, k: &str| {
        let t = l.trim_start();
        t.split('=').next().map(|x| x.trim().eq_ignore_ascii_case(k)).unwrap_or(false) && t.contains('=') && !t.starts_with(';')
    };
    match lines.iter().position(|l| is_key(l, "host")) {
        Some(p) => lines[p] = format!("host = {}", ip),
        None => {
            let at = lines.iter().position(|l| l.trim() == "[lan]").map(|p| p + 1).unwrap_or(0);
            lines.insert(at, format!("host = {}", ip));
        }
    }
    if !lines.iter().any(|l| is_key(l, "relay_mode")) {
        lines.push("relay_mode = external".into());
    }
    std::fs::write(&path, lines.join("\r\n") + "\r\n")
}

fn start_game(dir: &Path) {
    match Command::new(dir.join("PES2017.exe")).current_dir(dir).spawn() {
        Ok(_) => say("Starting PES 2017..."),
        Err(e) => say(&format!("Could not start PES2017.exe ({}). Start it yourself.", e)),
    }
}

fn run_quiet(args: &[&str]) {
    let _ = no_window(Command::new(args[0]).args(&args[1..]))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn firewall(dir: &Path, host: bool) {
    if !cfg!(windows) {
        return;
    }
    let me = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
    let game = dir.join("PES2017.exe").display().to_string();
    let mut rules: Vec<(String, Vec<String>)> = vec![
        ("PES2017 LAN game".into(), vec![format!("program={}", game)]),
        ("PES2017 LAN app".into(), vec![format!("program={}", me)]),
    ];
    if host {
        rules.push(("PES2017 LAN server TCP".into(), vec!["protocol=TCP".into(), format!("localport={}", TCP_PORTS)]));
        rules.push(("PES2017 LAN server UDP".into(), vec!["protocol=UDP".into(), format!("localport={}", UDP_PORTS)]));
    }
    for (name, extra) in rules {
        let nm = format!("name={}", name);
        run_quiet(&["netsh", "advfirewall", "firewall", "delete", "rule", &nm]);
        let mut a: Vec<&str> = vec!["netsh", "advfirewall", "firewall", "add", "rule", &nm, "dir=in", "action=allow", "profile=any"];
        a.extend(extra.iter().map(|s| s.as_str()));
        run_quiet(&a);
    }
}

// ------------------------------------------------------------ addresses
/// [(ip, adapter label)] best first.  Virtual adapters (VirtualBox/VMware/Hyper-V host-only,
/// VPNs like Tailscale/ZeroTier/WireGuard) go last: other PCs can't reach the host on them.
fn local_ipv4s() -> Vec<(String, String)> {
    // (ip, alias, description, has default gateway)
    let mut found: Vec<(String, String, String, bool)> = Vec::new();
    if cfg!(windows) {
        let ps = "Get-NetIPConfiguration | ForEach-Object { $g = if ($_.IPv4DefaultGateway) {'1'} else {'0'}; \
                  foreach ($a in $_.IPv4Address) { $a.IPAddress + '|' + $_.InterfaceAlias + '|' + \
                  $_.InterfaceDescription + '|' + $g } }";
        if let Ok(o) = no_window(Command::new("powershell").args(["-NoProfile", "-Command", ps])).output() {
            for l in String::from_utf8_lossy(&o.stdout).lines() {
                let f: Vec<&str> = l.trim().split('|').collect();
                if f.len() == 4 {
                    found.push((f[0].into(), f[1].into(), f[2].into(), f[3] == "1"));
                }
            }
        }
    }
    if found.is_empty() {
        for probe in ["192.168.255.255:9", "10.255.255.255:9", "172.31.255.255:9", "8.8.8.8:9"] {
            if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
                if s.connect(probe).is_ok() {
                    if let Ok(a) = s.local_addr() {
                        found.push((a.ip().to_string(), "?".into(), String::new(), false));
                    }
                }
            }
        }
    }
    let is_virtual = |ip: &str, alias: &str, desc: &str| {
        let t = format!("{} {}", alias, desc).to_lowercase();
        let cgnat = ip.split('.').collect::<Vec<_>>().get(1).and_then(|x| x.parse::<u8>().ok())
            .map(|b| ip.starts_with("100.") && (64..128).contains(&b)).unwrap_or(false);
        cgnat || ["virtualbox", "vmware", "hyper-v", "vethernet", "virtual", "tap-", "tailscale", "zerotier",
                  "wireguard", "wintun", "vpn", "loopback", "npcap", "docker", "wsl"].iter().any(|k| t.contains(k))
    };
    let mut out: Vec<(u8, String, String)> = Vec::new();
    for (ip, alias, desc, gw) in found {
        if ip.starts_with("127.") || ip.starts_with("169.254.") || ip.starts_with("0.") || out.iter().any(|x| x.1 == ip) {
            continue;
        }
        let t = format!("{} {}", alias, desc).to_lowercase();
        let wifi = ["wi-fi", "wifi", "wlan", "wireless", "802.11"].iter().any(|k| t.contains(k));
        let rank = if is_virtual(&ip, &alias, &desc) {
            9
        } else if ip == "192.168.137.1" {
            2 // this PC's Windows Mobile Hotspot
        } else if !wifi && gw {
            0 // cable with a router
        } else if !wifi {
            1 // cable without a router (PC-to-PC / switch)
        } else if gw {
            3
        } else {
            4
        };
        let label = if ip == "192.168.137.1" {
            format!("{} - Mobile hotspot", alias)
        } else if rank == 9 {
            format!("{} - virtual/VPN, not for LAN play", alias)
        } else if wifi {
            format!("{} - WiFi", alias)
        } else {
            alias.clone()
        };
        out.push((rank, ip, label));
    }
    out.sort_by_key(|x| x.0);
    out.into_iter().map(|(_, ip, l)| (ip, l)).collect()
}

fn discover(tries: u32, wait: Duration) -> Option<String> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = s.set_broadcast(true);
    let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
    let mut targets = vec!["255.255.255.255".to_string()];
    for (ip, _) in local_ipv4s() {
        let p: Vec<&str> = ip.split('.').collect();
        if p.len() == 4 {
            let b = format!("{}.{}.{}.255", p[0], p[1], p[2]);
            if !targets.contains(&b) {
                targets.push(b);
            }
        }
    }
    let mut buf = [0u8; 256];
    for _ in 0..tries {
        for t in &targets {
            let _ = s.send_to(ASK, (t.as_str(), DISCOVERY_PORT));
        }
        let end = Instant::now() + wait;
        while Instant::now() < end {
            if let Ok((n, a)) = s.recv_from(&mut buf) {
                if buf[..n].starts_with(ANSWER) {
                    return Some(a.ip().to_string());
                }
            }
        }
    }
    None
}

fn discovery_responder() {
    let s = match UdpSocket::bind(("0.0.0.0", DISCOVERY_PORT)) {
        Ok(s) => s,
        Err(e) => {
            say(&format!("[discovery] port {} busy ({}): other PCs must type this PC's IP.", DISCOVERY_PORT, e));
            return;
        }
    };
    let mut buf = [0u8; 256];
    loop {
        match s.recv_from(&mut buf) {
            Ok((n, a)) if buf[..n].starts_with(ASK) => {
                let _ = s.send_to(ANSWER, a);
            }
            Ok(_) => {}
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

fn port_open(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(1)).is_ok()
}

fn start_relay(dir: &Path, port: u16) -> std::thread::JoinHandle<()> {
    let _ = std::fs::create_dir_all(dir.join("relay"));
    let log = dir.join("relay").join("relay.log");
    std::thread::spawn(move || {
        let sink: Box<dyn Write + Send> = match std::fs::File::create(&log) {
            Ok(f) => Box::new(f),
            Err(_) => Box::new(std::io::sink()),
        };
        if let Err(e) = pes17::relay_udp::serve("0.0.0.0", port, true, pes17::secure::proven_outer_key(), pes17::secure::FEEDBACK0, sink) {
            say(&format!("[ERROR] game relay: {}", e));
        }
    })
}

fn do_host(dir: &Path, no_game: bool, hostip: Option<&str>) {
    let ips = local_ipv4s();
    if ips.is_empty() {
        say("No network address found. Plug in the network cable and try again.");
        pause_exit(1);
    }
    // default: --hostip, else the address used last time (lan.ini) if still present, else best ranked
    let last = pes17::server::read_ini(&dir.join("lan.ini")).get("host").cloned().unwrap_or_default();
    let mut pick = ips.iter().position(|x| x.0 == last && !x.1.contains("virtual/VPN")).unwrap_or(0);
    if let Some(want) = hostip {
        match ips.iter().position(|x| x.0 == want) {
            Some(k) => pick = k,
            None => say(&format!("--hostip {} is not an address of this PC; choosing below.", want)),
        }
    }
    let (ip, name) = if ips.len() == 1 || (hostip.is_some() && ips[pick].0 == hostip.unwrap_or_default()) {
        ips[pick].clone()
    } else {
        say("\nThis PC has several network addresses. The other PCs must be on the SAME network:");
        for (k, (o, on)) in ips.iter().enumerate() {
            say(&format!("  {} = {}  ({}){}", k + 1, o, on, if k == pick { "   <- default" } else { "" }));
        }
        loop {
            match read_line(&format!("Press Enter for {}, or type a number: ", ips[pick].0)) {
                None => break ips[pick].clone(),
                Some(t) if t.is_empty() => break ips[pick].clone(),
                Some(t) => match t.parse::<usize>() {
                    Ok(k) if k >= 1 && k <= ips.len() => break ips[k - 1].clone(),
                    _ => {}
                },
            }
        }
    };
    say(&format!("This PC is the host: {}  ({})", ip, name));
    if let Err(e) = set_lan_host(dir, &ip) {
        say(&format!("Could not write lan.ini ({}).", e));
        pause_exit(1);
    }
    firewall(dir, true);

    let lg = Arc::new(Logger::new(&dir.join("pes17_server.log")));
    let cfg = Config::load(dir.to_path_buf(), None, &lg);
    let relay_port = cfg.relay_port;
    let srv = Server::new(cfg, lg.clone());
    if let Err(e) = srv.start_all() {
        say(&format!("\n[ERROR] The server did not start: {}", e));
        say("        Is another server window already open? Close it (or restart the PC) and try again.");
        pause_exit(1);
    }
    let mut relay = start_relay(dir, relay_port);
    std::thread::spawn(discovery_responder);
    std::thread::sleep(Duration::from_millis(300));
    if !port_open(srv.cfg.gate_port) {
        say("\n[ERROR] The server is not answering. Details: pes17_server.log");
        pause_exit(1);
    }
    if relay.is_finished() {
        say("\n[ERROR] The game relay did not start (port in use?). Details above.");
        pause_exit(1);
    }
    say("\n=== Server and relay are running. KEEP THIS WINDOW OPEN while playing. ===");
    say("Other PCs: run 'PES2017 LAN.exe' and choose Join.\n");
    if !no_game {
        start_game(dir);
    }
    loop {
        std::thread::sleep(Duration::from_secs(5));
        if relay.is_finished() {
            say("[WARNING] The game relay stopped; restarting it. (relay\\relay.log)");
            relay = start_relay(dir, relay_port);
        }
    }
}

fn valid_ip(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok()
}

fn do_join(dir: &Path, ip: Option<String>, no_game: bool) {
    let mut ip = ip;
    if ip.is_none() {
        say("Looking for the host on the network...");
        ip = discover(3, Duration::from_secs(2));
    }
    while ip.is_none() {
        say("\nNo host found. Is 'PES2017 LAN.exe' running as Host on the other PC,");
        say("and are both PCs on the same network?");
        match read_line("Press Enter to search again, or type the host's IP: ") {
            None => pause_exit(1),
            Some(t) if valid_ip(&t) => ip = Some(t),
            Some(_) => ip = discover(3, Duration::from_secs(2)),
        }
    }
    let ip = ip.unwrap();
    say(&format!("Host found: {}", ip));
    if let Err(e) = set_lan_host(dir, &ip) {
        say(&format!("Could not write lan.ini ({}).", e));
        pause_exit(1);
    }
    firewall(dir, false);
    if !no_game {
        start_game(dir);
    }
    say("You can close this window.");
    std::thread::sleep(Duration::from_secs(4));
}

fn main() {
    disable_quickedit();
    let args: Vec<String> = std::env::args().collect();
    let has = |n: &str| args.iter().any(|a| a == n);
    let get = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
    let dir: PathBuf = match get("--dir") {
        Some(d) => PathBuf::from(d),
        None => std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|x| x.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from(".")),
    };
    let _ = std::env::set_current_dir(&dir);
    say(&format!("{} {}", APP, VERSION));
    say(&"=".repeat(40));
    if !dir.join("PES2017.exe").exists() {
        say(&format!("PES2017.exe is not in this folder:\n  {}", dir.display()));
        say("Put 'PES2017 LAN.exe' in the PES 2017 game folder and run it from there.");
        pause_exit(1);
    }
    if let Err(e) = ensure_patch(&dir) {
        say(&format!("Could not install dinput8.dll ({}). Is the game running? Close it first.", e));
        pause_exit(1);
    }
    let no_game = has("--no-game");
    let mode = if has("--host") {
        "1".to_string()
    } else if has("--join") {
        "2".to_string()
    } else {
        say("\n  1 = HOST  (this PC runs the server; only ONE PC does this)");
        say("  2 = JOIN  (another PC is the host)\n");
        loop {
            match read_line("Type 1 or 2 and press Enter: ") {
                None => pause_exit(1),
                Some(m) if m == "1" || m == "2" => break m,
                _ => {}
            }
        }
    };
    if mode == "1" {
        do_host(&dir, no_game, get("--hostip").as_deref());
    } else {
        do_join(&dir, get("--ip").filter(|x| valid_ip(x)), no_game);
    }
}
