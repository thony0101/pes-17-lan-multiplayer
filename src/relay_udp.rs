//! The relay's UDP loop (shared by kps_relay.exe and the app).
use crate::relay::Relay;
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const TICK_MS: u64 = 10;
const FLUSH_MS: u64 = 500;

#[cfg(windows)]
mod win {
    #[link(name = "winmm")]
    extern "system" {
        pub fn timeBeginPeriod(u: u32) -> u32;
    }
    #[link(name = "ws2_32")]
    extern "system" {
        pub fn WSAIoctl(
            s: usize,
            code: u32,
            inb: *const u32,
            inlen: u32,
            outb: *mut u8,
            outlen: u32,
            ret: *mut u32,
            ov: *mut u8,
            cr: *mut u8,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetCurrentProcess() -> isize;
        pub fn SetPriorityClass(h: isize, c: u32) -> i32;
    }
    pub const SIO_UDP_CONNRESET: u32 = 0x9800000C;
}

pub fn serve(host: &str, port: u16, verbose: bool, outer: Vec<u8>, fb0: u8, sink: Box<dyn Write + Send>) -> Result<(), String> {
    let s2 = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .map_err(|e| format!("socket: {}", e))?;
    let _ = s2.set_recv_buffer_size(4 << 20);
    let _ = s2.set_send_buffer_size(4 << 20);
    let bind: SocketAddr = format!("{}:{}", host, port).parse().map_err(|e| format!("host:port: {}", e))?;
    s2.bind(&bind.into()).map_err(|e| format!("cannot bind udp {}: {}", bind, e))?;
    let sock: UdpSocket = s2.into();
    #[cfg(windows)]
    unsafe {
        use std::os::windows::io::AsRawSocket;
        let off: u32 = 0;
        let mut ret: u32 = 0;
        // ICMP port-unreachable from a peer that left would make recv_from fail (WinError 10054)
        win::WSAIoctl(
            sock.as_raw_socket() as usize,
            win::SIO_UDP_CONNRESET,
            &off,
            4,
            std::ptr::null_mut(),
            0,
            &mut ret,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        win::timeBeginPeriod(1);
        win::SetPriorityClass(win::GetCurrentProcess(), 0x80); // HIGH_PRIORITY_CLASS
    }
    let out = std::sync::Arc::new(std::sync::Mutex::new(std::io::BufWriter::with_capacity(1 << 16, sink)));
    let o2 = out.clone();
    let log: Option<Box<dyn FnMut(String)>> = if verbose {
        Some(Box::new(move |s: String| {
            let mut w = o2.lock().unwrap();
            let _ = writeln!(w, "{}", s);
        }))
    } else {
        None
    };
    let mut relay = Relay::new(outer.clone(), fb0, log);
    {
        let mut w = out.lock().unwrap();
        let _ = writeln!(w, "kps_relay (rust) listening on udp {}:{} (outer key {} bytes)", host, port, outer.len());
        let _ = w.flush();
    }
    let t0 = Instant::now();
    let now_ms = |t0: &Instant| t0.elapsed().as_millis() as i64;
    let mut next_tick = Instant::now();
    let mut next_flush = Instant::now() + Duration::from_millis(FLUSH_MS);
    let mut addrs: std::collections::HashMap<String, SocketAddr> = std::collections::HashMap::new();
    let mut buf = vec![0u8; 0x10000];
    let send = |sock: &UdpSocket, addrs: &std::collections::HashMap<String, SocketAddr>, a: &str, d: &[u8]| {
        if let Some(sa) = addrs.get(a) {
            if let Err(e) = sock.send_to(d, sa) {
                eprintln!("sendto {}: {} (ignored)", sa, e);
            }
        }
    };
    loop {
        let now = Instant::now();
        let wait = next_tick.saturating_duration_since(now).max(Duration::from_micros(500));
        let _ = sock.set_read_timeout(Some(wait));
        match sock.recv_from(&mut buf) {
            Ok((n, sa)) => {
                let key = sa.to_string();
                addrs.entry(key.clone()).or_insert(sa);
                for (a, d) in relay.handle(&key, &buf[..n], now_ms(&t0)) {
                    send(&sock, &addrs, &a, &d);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => {
                let mut w = out.lock().unwrap();
                let _ = writeln!(w, "recvfrom: {} (ignored)", e);
            }
        }
        let now = Instant::now();
        if now >= next_tick {
            next_tick = now + Duration::from_millis(TICK_MS);
            for (a, d) in relay.tick(now_ms(&t0)) {
                send(&sock, &addrs, &a, &d);
            }
            if addrs.len() > 4 * relay.peers.len() + 64 {
                let live: std::collections::HashSet<String> = relay.peers.iter().map(|p| p.addr.clone()).collect();
                addrs.retain(|k, _| live.contains(k));
            }
        }
        if now >= next_flush {
            next_flush = now + Duration::from_millis(FLUSH_MS);
            let _ = out.lock().unwrap().flush();
        }
    }
}

