//! pes17_server (Rust): the LAN server alone (no relay).
//!   pes17_server [--base DIR] [--advertise IP] [--quiet]
use pes17::server::{Config, Logger, Server};
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let get = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
    let base = get("--base").map(std::path::PathBuf::from).unwrap_or_else(|| std::env::current_dir().unwrap());
    let lg = Arc::new(Logger::new(&base.join("pes17_server.log")));
    if args.iter().any(|a| a == "--quiet") {
        lg.console.store(false, std::sync::atomic::Ordering::Relaxed);
    }
    let cfg = Config::load(base, get("--advertise"), &lg);
    let srv = Server::new(cfg, lg.clone());
    if let Err(e) = srv.start_all() {
        lg.log("MAIN", &format!("cannot start: {}", e));
        std::process::exit(1);
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}
