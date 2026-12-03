# pes17-lan-revival

One-click LAN multiplayer for Pro Evolution Soccer 2017: a Rust re-implementation of the game's online server and team-match relay, shipped as a single Windows exe.

PES 2017's official online servers are no longer running. This project emulates the parts of those servers that the game needs, on your local network, so that friendly matches and team (co-op) lobbies work between PCs.

> This is an unofficial fan project. It is not affiliated with or endorsed by Konami. You need your own legitimate copy of Pro Evolution Soccer 2017. No game files are included in this repository.

This repository has two implementations:

- **Rust (main):** the crate at the root. It builds a single static Windows exe with no runtime dependencies. Players should use this one.
- **Python (original):** in [`python/`](python/). The first working version. It is kept as the reference that the Rust code is tested against, and it can still be run directly with Python 3.

## Features

- Friendly matches and Friendly Lobby rooms over LAN.
- Team (MOM) lobbies through a built-in game relay (`kps_relay`).
- Automatic host discovery: joining PCs find the host without typing an IP.
- Windows firewall rules are created for the required ports.
- Server and relay run as a single executable, or as separate binaries for development and testing.

## Binaries

The crate builds three binaries.

| Binary | Windows file name | Purpose |
|---|---|---|
| `pes17_lan` | `PES2017 LAN.exe` | All-in-one app for players. Hosts or joins a LAN game and launches the game. |
| `pes17_server` | `pes17_server.exe` | The server alone: gate, account and menu protocols, HTTP and STUN. |
| `kps_relay` | `kps_relay.exe` | The team-match UDP relay alone. |

### pes17_lan (PES2017 LAN.exe)

Put the exe next to `PES2017.exe` on every PC and run it. It asks for administrator rights (UAC manifest) because it creates firewall rules.

- **1 = Host**: opens firewall ports with `netsh`, starts the server and the relay, answers LAN discovery on UDP 10098, then launches the game.
- **2 = Join**: finds the host automatically, writes `lan.ini`, then launches the game.

Command-line flags (all optional, they skip the menu):

| Flag | Meaning |
|---|---|
| `--host` | Host mode. |
| `--hostip IP` | Use this address for hosting. |
| `--join` | Join mode. |
| `--ip IP` | Join this host address directly, without discovery. |
| `--no-game` | Do not launch `PES2017.exe` after setup. |
| `--dir DIR` | Game folder to use instead of the current one. |

The host IP chooser skips virtual and VPN adapters (VirtualBox, VMware, Hyper-V, Tailscale, ZeroTier, WireGuard and similar), because other PCs cannot reach the host on those. If several addresses remain, the app lists them and remembers the last one you used.

The exe embeds `dinput8.dll` and a default `lan.ini`, and copies both into the game folder.

### pes17_server

```
pes17_server [--base DIR] [--advertise IP] [--quiet]
```

- `--base DIR`: folder that contains `lan.ini` and receives `pes17_server.log`. Defaults to the current directory.
- `--advertise IP`: the address the server reports to clients. Overrides `host` in `lan.ini`.
- `--quiet`: do not echo the log to the console.

Configuration comes from `lan.ini`. An optional `proto_opt.json` in the same folder can override netcode tuning values; it is deep-merged over the built-in defaults.

### kps_relay

```
kps_relay [--port 10010] [--host 0.0.0.0] [--verbose]
kps_relay --replay-captures
kps_relay --replay-events FILE
```

- `--port`: UDP port to listen on. Default 10010.
- `--host`: bind address. Default `0.0.0.0`.
- `--verbose` (or `--trace`): log more detail.
- `--replay-captures`: feed the 36 recorded key-exchange captures through the relay and check that all are accepted. Exits 0 on success.
- `--replay-events FILE`: replay a scripted event file and print the resulting events, outputs and log lines. Used by the differential tests.

## Modules

| Module | Contents |
|---|---|
| `secure.rs` | RC4, the CBC-RC4 frame cipher, frame builder and decoder, and key derivation for the KPS relay key exchange. |
| `lltcp.rs` | Reliable-UDP layer: L1/L2 framing and the per-peer reliable transport. |
| `relay.rs` | Relay logic and peer state (port of the Python relay). |
| `relay_udp.rs` | UDP loop for the relay, shared by `kps_relay` and `pes17_lan`. |
| `ncl.rs` | NCL protocol: frame XOR and MD5, Blowfish ECB, payload envelope. |
| `msgpack.rs` | MessagePack subset used by the game, plus a dynamic value type. |
| `schema.rs` | Reply field types per command, and value coercion. Reads `pes17_schema.json`, which is compiled into the binary. |
| `server.rs` | Gate, account and menu servers over TCP and UDP, HTTP, STUN, Friendly Lobby rooms, MOM and team lobby replies, configuration loading. |
| `src/bin/*.rs` | The three entry points. |

## Ports

Defaults, as set in `src/lan.ini` and `src/server.rs`. All of them can be changed in `lan.ini`.

| Service | Protocol | Default port | `lan.ini` key |
|---|---|---|---|
| HTTP | TCP | 8080 | `port` |
| Gate | TCP and UDP | 10000 | `gate_port` |
| Account | TCP and UDP | 10001 | `account_port` |
| Menu | TCP and UDP | 10002 | `menu_port` |
| STUN | UDP | 3478 | `stun_port` |
| Game relay | UDP | 10010 | `relay_port` |
| LAN discovery | UDP | 10098 | (fixed in `pes17_lan`) |

The host opens `8080,10000-10002,10010` for TCP and `3478,10000,10010,10098,5730-5739` for UDP. The `5730-5739` range is opened by the host app as part of its firewall rules.

## Configuration

`lan.ini` (the one shipped in `src/lan.ini` is the default) is read from the server's base folder. Key entries:

| Key | Default | Notes |
|---|---|---|
| `host` | `127.0.0.1` | The LAN IP of the host PC. Every PC, including the host, must use the host's LAN IP. `127.0.0.1` only works for a single-PC test, because the game's STUN check compares the address reported by the server with the address the game bound. |
| `svrlist_types` | `GATE,ACCOUNT,MENU` | Server types returned in the server list. |
| `svrgid` | `1` | Server group id. |
| `pairing` | `0` | Set to `1` to let the server pair the first two queued players for matchmaking. |
| `verbose` | `0` | Full hex dumps in the log. Enable only for debugging. |
| `relay_mode` | `external` | The game relay runs as a separate process (`kps_relay`). |
| `result_str` | empty | Leave empty. Any other value is shown to the player as an error code. |

## Building

### Native build (Linux or Windows host)

```
cargo build --release
```

This builds all three binaries. `build.rs` only embeds the Windows manifest when the target is Windows, so native builds do not need extra tools.

### Cross-compiling a Windows exe from Linux

1. Add the target:
   ```
   rustup target add x86_64-pc-windows-gnullvm
   ```
2. Install [llvm-mingw](https://github.com/mstorsjo/llvm-mingw) and note where its `bin` directory is.
3. Add llvm-mingw's `bin` folder to your `PATH` (`.cargo/config.toml` uses `x86_64-w64-mingw32-clang` as the linker), or edit `linker` there to a full path.
4. Build:
   ```
   cargo build --release --target x86_64-pc-windows-gnullvm
   ```

The resulting exes are statically linked (`crt-static`), so they need no extra DLLs. Rename `pes17_lan.exe` to `PES2017 LAN.exe` before giving it to players.

`build.rs` embeds `res/app.manifest` (which requests administrator rights) into `pes17_lan.exe` by running `llvm-windres`. It uses `x86_64-w64-mingw32-windres` from `PATH` by default; set the `WINDRES` environment variable to your own `x86_64-w64-mingw32-windres` if it is installed elsewhere.

## Testing

Unit tests (in `secure.rs` and `ncl.rs`):

```
cargo test
```

The relay's key-exchange captures can also be checked directly with `kps_relay --replay-captures`.

Differential tests compare the Rust code against the Python version in `python/`. They replay real recorded traffic from the game and check that every reply matches:

- `tests/diff_relay.py`: drives the relay through scripted sessions (key exchange, routing, acknowledgements, resends, keep-alives, idle drop) and compares every outgoing datagram and log line. Usage: `python3 tests/diff_relay.py path/to/kps_relay`.
- `tests/diff_server.py`: replays recorded client requests against both servers and compares replies, server pushes, HTTP and STUN answers. Usage: `python3 tests/diff_server.py RUST_SERVER_BIN LOG [LOG...]`.

Results reported for the current code:

- Relay: 1662 events, 0 mismatches.
- Server: about 5200 real requests, 0 mismatches.

The relay test needs only Python 3. The server test needs a server log (`pes17_server.log`) recorded from real game sessions; the logs are not included in the repository.

## Usage quickstart

1. Copy `PES2017 LAN.exe` into the PES 2017 game folder (next to `PES2017.exe`) on every PC.
2. On the host PC, run `PES2017 LAN.exe` and choose **1**.
3. On every other PC, run `PES2017 LAN.exe` and choose **2**. It finds the host automatically.
4. Start the game from the app, or from `PES2017.exe`, and play.

Requirements and tips:

- All PCs must have identical game data (the same patch and option file). Otherwise matches desync.
- Use wired Ethernet when possible.
- The PCs must be on the same LAN. If discovery fails, the joining app asks you to press Enter to search again or type the host's IP. You can also pass the IP up front with `--ip`.
- Logs are written next to the server (`pes17_server.log`) and the relay (`relay/relay.log`).

## Python version

The original implementation lives in `python/` and needs only Python 3 (standard library).

| Path | Purpose |
|---|---|
| `python/pes17_gate_server.py` | The server: gate, account and menu protocols, HTTP and STUN. Reads `lan.ini` (and optional `proto_opt.json`) from its own folder, or from `PES17_BASE` if set. |
| `python/ncl_proto.py`, `bf_tables.py`, `pes17_schema.py`, `pes17_schema.json` | Protocol framing, Blowfish tables and the reply schema. |
| `python/relay/kps_relay.py` | The team-match UDP relay (`--port 10010 --verbose`; `--replay-captures` to self-check). See `python/relay/README_RELAY.md`. |
| `python/lan_app/pes17_lan_app.py` | The earlier one-click app (Host/Join menu). `build.sh` packs it into a Windows exe with PyInstaller under Wine. |

Running it on the host PC (from the game folder, with `lan.ini` set to the host's LAN IP):

```
python pes17_gate_server.py
python relay/kps_relay.py --port 10010
```

## Repository layout

```
Cargo.toml          package and binary definitions
build.rs            embeds the Windows manifest into pes17_lan.exe
.cargo/config.toml  Windows cross-compile target settings
res/                app.rc and app.manifest
src/                library modules and entry points (src/bin/)
src/lan.ini         default configuration, embedded into the app
src/dinput8.dll     game-side DLL, embedded and copied by the app
src/pes17_schema.json  reply schema used by schema.rs
tests/              differential tests (Rust vs Python)
python/             original Python server, relay and app
```

## License

No license file is included in this repository yet.
