"""PES 2017 LAN - one-click app (built into "PES2017 LAN.exe").

Put the exe in the game folder (next to PES2017.exe) on every PC and run it.
  Host  : this PC runs the server + game relay, then the game starts.
  Join  : finds the host on the network by itself, then the game starts.
No Python, no lan.ini editing.

Command line (optional): --host | --join [--ip A.B.C.D] [--no-game]
"""
import multiprocessing
import os
import re
import socket
import subprocess
import sys
import threading
import time

APP = "PES2017 LAN"
VERSION = "1.1 (2026-12-02, Rust relay)"
DISCOVERY_PORT = 10098
ASK = b"PES17LAN?1"
ANSWER = b"PES17LAN!1"
GAME_PORTS_TCP = "8080,10000-10002,10010"
GAME_PORTS_UDP = "3478,10000,10010,10098,5730-5739"

FROZEN = getattr(sys, "frozen", False)
GAME_DIR = os.path.dirname(os.path.abspath(sys.executable if FROZEN else __file__))
RES = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))


def say(msg=""):
    print(msg, flush=True)


def pause_exit(code):
    try:
        input("\nPress Enter to close...")
    except Exception:
        pass
    sys.exit(code)


# ------------------------------------------------------------ game folder
def ensure_patch():
    """Copy the bundled LAN patch (dinput8.dll) next to PES2017.exe."""
    src = os.path.join(RES, "dinput8.dll")
    dst = os.path.join(GAME_DIR, "dinput8.dll")
    with open(src, "rb") as f:
        want = f.read()
    if os.path.exists(dst):
        with open(dst, "rb") as f:
            if f.read() == want:
                return
        bak = dst + ".bak-lanapp"
        if not os.path.exists(bak):
            os.replace(dst, bak)
            say("Saved your old dinput8.dll as dinput8.dll.bak-lanapp")
    with open(dst, "wb") as f:
        f.write(want)
    say("Installed the LAN patch (dinput8.dll).")


def set_lan_host(ip):
    """Write host = ip into lan.ini (create it from the bundled one if missing)."""
    path = os.path.join(GAME_DIR, "lan.ini")
    if not os.path.exists(path):
        with open(os.path.join(RES, "lan.ini"), "rb") as f:
            text = f.read().decode("utf-8", "replace")
    else:
        with open(path, "rb") as f:
            text = f.read().decode("utf-8", "replace")
    if re.search(r"(?m)^\s*host\s*=", text):
        text = re.sub(r"(?m)^(\s*host\s*=).*$", r"\g<1> " + ip, text, count=1)
    else:
        text = text.replace("[lan]", "[lan]\r\nhost = " + ip, 1)
    if not re.search(r"(?m)^\s*relay_mode\s*=", text):
        text += "\r\nrelay_mode = external\r\n"
    text = re.sub(r"\r?\n", "\r\n", text)
    with open(path, "wb") as f:
        f.write(text.encode("utf-8"))


def start_game():
    exe = os.path.join(GAME_DIR, "PES2017.exe")
    try:
        subprocess.Popen([exe], cwd=GAME_DIR)
        say("Starting PES 2017...")
    except OSError as e:
        say("Could not start PES2017.exe (%s). Start it yourself." % e)


def run_quiet(cmd):
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=30)
    except Exception:
        pass


def firewall(host):
    if os.name != "nt":
        return
    rules = [("PES2017 LAN game", ["program=" + os.path.join(GAME_DIR, "PES2017.exe")]),
             ("PES2017 LAN app", ["program=" + sys.executable])]
    if host:
        rules += [("PES2017 LAN server TCP", ["protocol=TCP", "localport=" + GAME_PORTS_TCP]),
                  ("PES2017 LAN server UDP", ["protocol=UDP", "localport=" + GAME_PORTS_UDP])]
    for name, extra in rules:
        run_quiet(["netsh", "advfirewall", "firewall", "delete", "rule", "name=" + name])
        run_quiet(["netsh", "advfirewall", "firewall", "add", "rule", "name=" + name,
                   "dir=in", "action=allow", "profile=any"] + extra)


# ------------------------------------------------------------ addresses
def local_ipv4s():
    """[(ip, adapter name)] best first: Ethernet, then others; no loopback/APIPA."""
    found = []
    if os.name == "nt":
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { $_.IPAddress + '|' + $_.InterfaceAlias }"],
                capture_output=True, text=True, timeout=20,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
            for line in out.splitlines():
                if "|" in line:
                    ip, name = line.strip().split("|", 1)
                    found.append((ip, name))
        except Exception:
            pass
    if not found:
        try:
            for ai in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                found.append((ai[4][0], "?"))
        except OSError:
            pass
        for probe in ("192.168.255.255", "10.255.255.255", "8.8.8.8"):
            try:   # the address the PC would use to reach that network (no packet sent)
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect((probe, 9))
                found.append((s.getsockname()[0], "?"))
                s.close()
            except OSError:
                pass
    seen, out = set(), []
    for ip, name in found:
        if ip in seen or ip.startswith("127.") or ip.startswith("169.254."):
            continue
        seen.add(ip)
        out.append((ip, name))

    def rank(item):
        n = item[1].lower()
        if "ethernet" in n and "vethernet" not in n:
            return 0
        if "vethernet" in n or "virtual" in n or "vmware" in n or "virtualbox" in n:
            return 3
        if "wi-fi" in n or "wifi" in n or "wlan" in n:
            return 2
        return 1
    out.sort(key=rank)
    return out


def broadcasts():
    addrs = {"255.255.255.255"}
    for ip, _ in local_ipv4s():
        a = ip.split(".")
        if len(a) == 4:
            addrs.add(".".join(a[:3] + ["255"]))
    return sorted(addrs)


def discover(tries=3, wait=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(("0.0.0.0", 0))
    s.settimeout(0.3)
    targets = broadcasts()
    try:
        for _ in range(tries):
            for b in targets:
                try:
                    s.sendto(ASK, (b, DISCOVERY_PORT))
                except OSError:
                    pass
            end = time.time() + wait
            while time.time() < end:
                try:
                    data, addr = s.recvfrom(256)
                except socket.timeout:
                    continue
                except OSError:
                    continue
                if data.startswith(ANSWER):
                    return addr[0]
    finally:
        s.close()
    return None


def discovery_responder():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", DISCOVERY_PORT))
    except OSError as e:
        say("[discovery] port %d busy (%s): other PCs must type this PC's IP." % (DISCOVERY_PORT, e))
        return
    while True:
        try:
            data, addr = s.recvfrom(256)
            if data.startswith(ASK):
                s.sendto(ANSWER, addr)
        except OSError:
            time.sleep(0.2)


# ------------------------------------------------------------ host parts
def relay_process(game_dir):
    """Child process: the KPS game relay, high priority, log in relay/relay.log."""
    os.makedirs(os.path.join(game_dir, "relay"), exist_ok=True)
    f = open(os.path.join(game_dir, "relay", "relay.log"), "w", encoding="utf-8", buffering=1 << 16)
    sys.stdout = sys.stderr = f
    if os.name == "nt":
        try:
            import ctypes
            k = ctypes.windll.kernel32
            k.SetPriorityClass(k.GetCurrentProcess(), 0x80)     # HIGH_PRIORITY_CLASS
        except Exception:
            pass
    import kps_relay
    kps_relay.run_udp(10010, True, kps_relay.proven_outer_key(), kps_relay.FEEDBACK0)


class _RustRelay:
    """The Rust relay (kps_relay.exe, bundled): own process, sets HIGH priority itself."""
    def __init__(self, exe, game_dir):
        os.makedirs(os.path.join(game_dir, "relay"), exist_ok=True)
        self.log = open(os.path.join(game_dir, "relay", "relay.log"), "wb")
        self.p = subprocess.Popen([exe, "--port", "10010", "--verbose"], stdout=self.log,
                                  stderr=subprocess.STDOUT, cwd=game_dir)
        import atexit
        atexit.register(self.stop)

    def is_alive(self):
        return self.p.poll() is None

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()


def start_relay():
    exe = os.environ.get("PES17_RELAY_EXE") or os.path.join(RES, "kps_relay.exe")
    if os.path.exists(exe) and (os.name == "nt" or os.environ.get("PES17_RELAY_EXE")):
        say("Game relay: Rust (kps_relay.exe)")
        return _RustRelay(exe, GAME_DIR)
    say("Game relay: Python")
    r = multiprocessing.Process(target=relay_process, args=(GAME_DIR,), daemon=True)
    r.start()
    return r


def server_thread():
    os.environ["PES17_BASE"] = GAME_DIR
    sys.argv = [sys.argv[0]]
    import pes17_gate_server
    pes17_gate_server.main()


def port_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def do_host(no_game):
    ips = local_ipv4s()
    if not ips:
        say("No network address found. Plug in the network cable and try again.")
        pause_exit(1)
    ip, name = ips[0]
    say("This PC is the host: %s  (%s)" % (ip, name))
    for other, oname in ips[1:]:
        say("   also on: %s (%s)" % (other, oname))
    set_lan_host(ip)
    firewall(True)

    relay = start_relay()
    threading.Thread(target=discovery_responder, daemon=True).start()
    threading.Thread(target=server_thread, daemon=True).start()

    for _ in range(50):
        if port_open(10000):
            break
        time.sleep(0.2)
    if not port_open(10000) or not relay.is_alive():
        say("\n[ERROR] The server did not start. Is another server window already open?")
        say("        Close it (or restart the PC) and try again. Details: pes17_server.log")
        pause_exit(1)
    say("\n=== Server and relay are running. KEEP THIS WINDOW OPEN while playing. ===")
    say("Other PCs: run 'PES2017 LAN.exe' and choose Join.\n")
    if not no_game:
        start_game()
    try:
        while True:
            time.sleep(5)
            if not relay.is_alive():
                say("[WARNING] The game relay stopped. Restart this app. (relay\\relay.log)")
                relay = start_relay()
    except KeyboardInterrupt:
        pass


def do_join(ip, no_game):
    if not ip:
        say("Looking for the host on the network...")
        ip = discover()
    while not ip:
        say("\nNo host found. Is 'PES2017 LAN.exe' running as Host on the other PC,")
        say("and are both PCs on the same network?")
        typed = input("Press Enter to search again, or type the host's IP: ").strip()
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", typed):
            ip = typed
        else:
            ip = discover()
    say("Host found: %s" % ip)
    set_lan_host(ip)
    firewall(False)
    if not no_game:
        start_game()
    say("You can close this window.")
    time.sleep(4)


def main():
    multiprocessing.freeze_support()
    if FROZEN:
        os.chdir(GAME_DIR)
    args = sys.argv[1:]
    say("%s %s" % (APP, VERSION))
    say("=" * 40)
    if not os.path.exists(os.path.join(GAME_DIR, "PES2017.exe")):
        say("PES2017.exe is not in this folder:\n  %s" % GAME_DIR)
        say("Put 'PES2017 LAN.exe' in the PES 2017 game folder and run it from there.")
        pause_exit(1)
    try:
        ensure_patch()
    except OSError as e:
        say("Could not install dinput8.dll (%s). Is the game running? Close it first." % e)
        pause_exit(1)

    no_game = "--no-game" in args
    ip = None
    if "--ip" in args:
        i = args.index("--ip")
        ip = args[i + 1] if i + 1 < len(args) else None
    if "--host" in args:
        mode = "1"
    elif "--join" in args:
        mode = "2"
    else:
        say("\n  1 = HOST  (this PC runs the server; only ONE PC does this)")
        say("  2 = JOIN  (another PC is the host)\n")
        mode = ""
        while mode not in ("1", "2"):
            mode = input("Type 1 or 2 and press Enter: ").strip()
    if mode == "1":
        do_host(no_game)
    else:
        do_join(ip, no_game)


if __name__ == "__main__":
    main()
