#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pes17_gate_server.py - local Konami online endpoint emulator for PES 2017 LAN play.

The gate protocol is fully implemented (see ncl_proto.py for the layer
documentation and WORKLOG.md for how it was recovered):

    TCP frame  = XOR4( cmd u16be | len u16be | seq u32be | md5[16] | payload )
    payload    = Blowfish-ECB( u32be len | u32be len | u8 0 | msgpack )
    message    = MessagePack map, e.g.
                 {"msgid":"CMD_GET_SVRLIST","rqid":2,"svrtype":"GATE",...}

Services on the host PC:
  TCP :10000   ncl gate           (GATE commands, encrypted)
  TCP :10001   ncl account server (same protocol, advertised as ACCOUNT)
  TCP :10002   ncl menu server    (same protocol, advertised as MENU)
  UDP :3478    STUN binding responder (RFC5389 + RFC3489 attributes)
  TCP :8080    HTTP GateInfo / info service / trial save stubs

Everything is logged to pes17_server.log; raw captures go to captures/.
"""

import argparse
import datetime
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# Folder for lan.ini, logs, players.json, proto_opt.json.  The one-file app
# (PES2017 LAN.exe) sets PES17_BASE to the game folder, because __file__ is
# then inside its temporary unpack folder.
BASE = os.environ.get("PES17_BASE") or os.path.dirname(os.path.abspath(__file__))

import ncl_proto

# CMD_GET_SERVER_ENV proto_opt: JSON parsed by the client (jsoncpp), see the
# comment at its use.  Every other OnlineSystem key keeps the game default.
PROTO_OPT = json.dumps({
    "P2P": {"OnlineSystem": {"VoiceChatEnable": False}},
    "CS": {"OnlineSystem": {"VoiceChatEnable": False}},
}, separators=(",", ":"))


def _deep_merge(dst, src):
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge(dst[k], v)
        else:
            dst[k] = v


def load_proto_opt_overrides():
    """Merge proto_opt.json (next to this file) into PROTO_OPT, if present.

    Netcode tuning without code changes.  Team (relay) matches read the "CS"
    profile, e.g. {"CS": {"MatchCommandBufferingControl": {"MinBufferSize": 3}}}
    (reader 0x356e532, profile pick 0x356ec42).  Keys starting with "_" are
    comments and are dropped.  Delete the file to go back to game defaults."""
    global PROTO_OPT
    path = os.path.join(BASE, "proto_opt.json")
    if not os.path.exists(path):
        log("MAIN", "proto_opt: game defaults (no proto_opt.json)")
        return
    try:
        with open(path, encoding="utf-8") as f:
            extra = json.load(f)
        if not isinstance(extra, dict):
            raise ValueError("top level must be an object")
    except Exception as e:
        log("MAIN", "proto_opt.json IGNORED (%s): using game defaults" % e)
        return

    def strip(o):
        return {k: strip(v) if isinstance(v, dict) else v
                for k, v in o.items() if not k.startswith("_")}

    base = json.loads(PROTO_OPT)
    _deep_merge(base, strip(extra))
    PROTO_OPT = json.dumps(base, separators=(",", ":"))
    log("MAIN", "proto_opt from proto_opt.json: %s" % PROTO_OPT)

# Per-connection local address.  A client behind Windows hotspot NAT reaches
# us on a different interface than the host PC; advertising the address each
# client actually connected to keeps every client on its own interface (no NAT,
# so each player keeps a distinct IP).
_tl = threading.local()


def reply_ip(cfg):
    if getattr(cfg, "force_advertise", False):   # --advertise given: always use it (Oracle NAT)
        return cfg.advertise_ip
    ip = getattr(_tl, "local_ip", None)
    if ip and not ip.startswith("0."):
        return ip
    return cfg.advertise_ip

import pes17_schema
from ncl_proto import (XOR_KEY, FrameError, cmd_name, frame_decode,
                       frame_encode, payload_decode, payload_encode,
                       peek_length)

CAPDIR = os.path.join(BASE, "captures")
LOGFILE = os.path.join(BASE, "pes17_server.log")

_log_lock = threading.Lock()
_conn_n = 0


# VERBOSE = 1 (lan.ini "verbose = 1") restores hex dumps, per-packet capture
# files and full console output.  Default 0: the log file keeps every line,
# but nothing slow runs on the reply path (Windows console printing and hex
# formatting added 50-100 ms to STUN / NCL replies).
VERBOSE = 0
_log_fh = None
CONSOLE_MAX = 220


def log(tag, msg):
    global _log_fh
    line = "%s [%s] %s" % (datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3], tag, msg)
    with _log_lock:
        try:
            if _log_fh is None:
                _log_fh = open(LOGFILE, "a", encoding="utf-8", buffering=1)
            _log_fh.write(line + "\n")
        except Exception:
            _log_fh = None
        try:
            if VERBOSE:
                print(line, flush=True)
            else:
                first = line.split("\n", 1)[0]
                print(first if len(first) <= CONSOLE_MAX else first[:CONSOLE_MAX] + " ...", flush=True)
        except Exception:
            pass


def hexdump(data, limit=512):
    if not VERBOSE:
        return "    (%dB; hex dump off, set verbose = 1 in lan.ini)" % len(data)
    out = []
    for i in range(0, min(len(data), limit), 16):
        chunk = data[i:i + 16]
        hexs = " ".join("%02X" % b for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append("    %04X: %-47s %s" % (i, hexs, asc))
    if len(data) > limit:
        out.append("    ... (%d more bytes)" % (len(data) - limit))
    return "\n".join(out)


def save_capture(kind, name, data):
    if not VERBOSE:
        return None
    try:
        os.makedirs(CAPDIR, exist_ok=True)
        path = os.path.join(CAPDIR, "%s_%s.bin" % (kind, name))
        with open(path, "ab") as f:
            f.write(b"\n== %s %s ==\n" % (datetime.datetime.now().isoformat().encode(), name.encode()))
            f.write(data)
        return path
    except Exception as e:
        log("CAP", "save failed: %s" % e)
        return None


# ==========================================================================
# gate / ncl server
# ==========================================================================

class ServerConfig(object):
    def __init__(self, advertise_ip, ports):
        self.advertise_ip = advertise_ip
        self.http_port = 8080
        self.ports = ports          # dict: svrtype -> port
        self._lock = threading.Lock()
        self.players = {}           # pid -> info (very small, for player list)
        self.next_pid = 1000
        self.session_key = None
        # Gate responses carry `result` as a 32-bit integer: 0 = success.
        # `result_ok` keeps the old ini knob working; `result_str` (new) makes
        # the server emit a *string* instead, in case the client compares the
        # parsed value textually (the generated parser copies this field with
        # std::string::assign, so both encodings are accepted by the wire
        # decoder; only the game logic decides which one is "success").
        self.result_ok = 0
        self.result_str = ""
        # --- test knobs (framing / timing experiments) ---
        self.reply_seq_mode = "echo"    # echo | plus1 | plus2 | plus3 | fixed:N
        self.reply_rqid_mode = "echo"   # echo | plus1 | fixed:N
        self.reply_delay_ms = 0
        self.close_after_reply = 0
        self.svrlist_empty = 0
        self.svrgid = 1
        self.svrlist_type_list = ["GATE", "ACCOUNT", "MENU"]
        # LAN matchmaking: entries registered by CMD_START_MATCHING.
        # `pairing` stays off until the address encoding has been confirmed
        # from a real client log (see README).
        self.match_queue = []
        self.pairing = 0
        self.netsci = 0             # 1 = old NETSCI banner probe on ncl ports
        self.auto_player = 1        # create a player on first login (skip menu)
        self.lobby_members = {}     # peer ip -> join time (Friendly Lobby)
        self.block_members = {}     # peer ip -> join time (lobby block)
        self.rooms = {}             # room_id -> {"owner", "req", "members"}
        self.next_room_id = 1000
        self.room_of = {}           # peer ip -> room_id
        self.ntl = {}               # peer ip -> NTL addresses (SEND_IPANDPORT_NTL)
        self.ident = {}             # peer ip -> npid/xuid from SET_CURRENTPLAYER
        self.sessions = {}          # conn number -> Session (for server push)

    # ------------------------------------------------------------------
    # watch subscriptions + server push
    #
    # REQWATCH / REQWATCHL commands stay registered on the client: after the
    # first reply the server pushes ReqWatchListMessageResult frames (same
    # msgid + rqid, list_type ADD / UPDATE / DEL; parser 0x357C96F).
    # 2026-11-12: without a room-list ADD push for a freshly created room,
    # ProcessOnlineLobbyFreePostCreateJoinRoom.cpp:127 could not find the
    # room / its own pid in TaskRoomListPingManager's map -> error VZLN127.
    def open_session(self, n, conn, ip):
        with self._lock:
            self.sessions[n] = Session(n, conn, ip)
        return self.sessions[n]

    def close_session(self, n):
        with self._lock:
            return self.sessions.pop(n, None)

    def subscribe(self, n, msgid, rqid, **extra):
        with self._lock:
            s = self.sessions.get(n)
            if s is not None:
                s.subs[msgid] = dict(rqid=rqid, seq=s.cur_seq, **extra)

    def mark_in_room(self, n, flag):
        with self._lock:
            s = self.sessions.get(n)
            if s is not None:
                s.in_room = flag

    def after_reply(self, n, fn):
        with self._lock:
            s = self.sessions.get(n)
        if s is not None:
            s.after.append(fn)

    def push_watch(self, msgid, list_type, key_name, entries, match=None):
        """Push a watch-list delta to every session subscribed to msgid."""
        with self._lock:
            targets = [(s, dict(s.subs[msgid])) for s in self.sessions.values()
                       if msgid in s.subs and (match is None or match(s, s.subs[msgid]))]
        for s, sub in targets:
            msg = {"msgid": msgid, "rqid": sub["rqid"],
                   "result": pes17_schema.SUCCESS, "list_type": list_type,
                   "list_num": len(entries), "list_key_name": key_name,
                   "list_data": [dict(e) for e in entries]}
            s.send(msg, sub.get("seq", 1))
            log("PUSH", "conn#%d %s %s %d entr%s" % (s.n, msgid, list_type, len(entries),
                                                     "y" if len(entries) == 1 else "ies"))

    def push_notice(self, watch_msgid, pids, data):
        """Relay CMD_SEND_(SYSTEM_)NOTICE to the listed players as an unsolicited
        CMD_WATCH_(SYSTEM_)NOTICE push.  The room owner uses this right after a
        join ("START:<owner pid>"); the guest never subscribes to it, the game
        keeps a passive CmdWatchSystemNotice listener instead."""
        want = set()
        for pid in pids or []:
            try:
                want.add(int(pid))
            except (TypeError, ValueError):
                pass
        with self._lock:
            ips = {ip for ip, pl in self.players.items() if pl.get("pid") in want}
            targets = [s for s in self.sessions.values() if s.alive and s.ip in ips]
            inroom = [s for s in targets if s.in_room]
        for s in (inroom or targets):
            s.send({"msgid": watch_msgid, "rqid": 0,
                    "result": pes17_schema.SUCCESS, "data": data}, s.cur_seq)
            log("PUSH", "conn#%d %s data=%r" % (s.n, watch_msgid, data))
        if not targets:
            log("PUSH", "%s: no session for pids %r" % (watch_msgid, sorted(want)))

    def push_entry_game(self, rid):
        """CMD_WATCH_ENTRY_GAME to every member: entrygame[{pid, entryNum,
        gameNum}].  The game marks a member "entered" (pressed Start Match)
        when gameNum >= 0, so not-yet-entered members MUST carry -1."""
        with self._lock:
            rm = self.rooms.get(rid)
            if rm is None:
                return
            members = list(rm["members"])
            entries = dict(rm.get("entries", {}))
        lst = [{"pid": self.pid_of(ip), "entryNum": i,
                "gameNum": 0 if entries.get(ip) == "TRUE" else -1}
               for i, ip in enumerate(members)]
        with self._lock:
            targets = [x for x in self.sessions.values()
                       if x.alive and x.ip in members and x.in_room]
        for x in targets:
            x.send({"msgid": "CMD_WATCH_ENTRY_GAME", "rqid": 0,
                    "result": pes17_schema.SUCCESS,
                    "entry_count": len(lst), "entrygame": lst}, x.cur_seq)
            log("PUSH", "conn#%d CMD_WATCH_ENTRY_GAME %r" % (x.n, lst))

    def push_roomstate(self, rid, state, event="StateChanged"):
        """CMD_WATCH_ROOMSTATE {event, owner_pid, state, password} to every
        member.  Consumer 0x346f823: StateChanged stores the phase; SETENV
        (2) calls 0x3452f21(1) and posts 0x1071118 = go to match setup."""
        with self._lock:
            rm = self.rooms.get(rid)
            if rm is None:
                return
            members = list(rm["members"])
            owner = rm["owner"]
            pw = str(rm.get("req", {}).get("password") or "")
        msg = {"msgid": "CMD_WATCH_ROOMSTATE", "rqid": 0,
               "result": pes17_schema.SUCCESS, "event": event,
               "owner_pid": self.pid_of(owner), "state": state, "password": pw}
        with self._lock:
            targets = [x for x in self.sessions.values()
                       if x.alive and x.ip in members and x.in_room]
        for x in targets:
            x.send(dict(msg), x.cur_seq)
            log("PUSH", "conn#%d CMD_WATCH_ROOMSTATE %s state=%s" % (x.n, event, state))

    def push_room_list(self, list_type, rid):
        if list_type == "DEL":
            entries = [{"room_id": rid}]
        else:
            with self._lock:
                rm = self.rooms.get(rid)
                rm = dict(rm) if rm else None
            if rm is None:
                return
            entries = [self.room_record(rid, rm)]
        self.push_watch("CMD_REQWATCHL_ROOMLIST", list_type, "room_id", entries)

    def push_room_players(self, rid, list_type, ips):
        with self._lock:
            rm = self.rooms.get(rid)
            owner = rm["owner"] if rm else None
            members = list(rm["members"]) if rm else []
        if list_type == "DEL":
            entries = [{"pid": self.pid_of(ip)} for ip in ips]
        else:
            entries = [self.room_member_record(ip, members.index(ip) if ip in members else 0,
                                               ip == owner) for ip in ips]
        self.push_watch("CMD_REQWATCHL_ROOMPLAYERLIST_NTL", list_type, "pid", entries,
                        match=lambda s, sub: sub.get("room_id") == rid)

    def drop_from_room(self, ip):
        """Remove ip from its room and push the change to everyone watching."""
        with self._lock:
            rid = self.room_of.get(ip)
            self.leave_room_locked(ip)
            still = rid in self.rooms
            if still:
                self.rooms[rid]["phase"] = "WAITING"
        if rid is None:
            return
        self.push_room_players(rid, "DEL", [ip]) if still else None
        self.push_room_list("UPDATE" if still else "DEL", rid)

    def pid_of(self, ip):
        p = self.player_for(ip)
        return int(p["pid"]) if p else self.pid_for_ip(ip)

    # ------------------------------------------------------------------
    # rooms
    def leave_room_locked(self, ip):
        rid = self.room_of.pop(ip, None)
        rm = self.rooms.get(rid)
        if rm is None:
            return
        if ip in rm["members"]:
            rm["members"].remove(ip)
        rm.get("guests", {}).pop(ip, None)
        if not rm["members"]:
            del self.rooms[rid]
        elif rm["owner"] == ip:
            rm["owner"] = rm["members"][0]

    def side_of(self, ip):
        """Side (HOME/AWAY/NONE) the player picked with CMD_ENTRY_GAME."""
        with self._lock:
            rm = self.rooms.get(self.room_of.get(ip))
            return (rm or {}).get("sides", {}).get(ip, "NONE")

    def room_member_record(self, ip, index, is_owner):
        """One entry of CmdReqwatchlRoomplayerlistNtl list_data."""
        p = self.player_for(ip) or {"pid": self.pid_for_ip(ip), "name": "PLAYER"}
        with self._lock:
            ntl = dict(self.ntl.get(ip) or {})
            ident = dict(self.ident.get(ip) or {})
            rm = self.rooms.get(self.room_of.get(ip))
            guest = dict((rm or {}).get("guests", {}).get(ip) or {})
        empty = {"address_family": 0, "sa_data": ""}
        side = self.side_of(ip)
        rec = {
            "pid": int(p["pid"]), "name": p.get("name", "PLAYER"),
            "room_player_id": index + 1, "room_entry_no": index,
            "game_entry_no": index, "lang": "US",
            "is_owner": "YES" if is_owner else "NO", "side": side,
            "host_addr": ntl.get("host_addr") or empty,
            "reflexive_addr": ntl.get("reflexive_addr") or empty,
            "relayed_addr": ntl.get("relayed_addr") or empty,
            "ntl_nat_type": ntl.get("ntl_nat_type", 0),
            "is_quality_bad": "NO", "has_guest": "YES" if guest else "NO",
        }
        for k in ("ina", "ina_online", "port_online", "ab_enet", "ab_online",
                  "xnaddr"):
            if k in ntl:
                rec[k] = ntl[k]
        for k in ("npid", "xuid", "xuid_one"):
            if k in ident:
                rec[k] = ident[k]
        if guest:
            # guest_info blob: parsed at 0x3f752b8, unpacked into the member's
            # second-controller slot by 0x3462997 (name, is_platform_guest...)
            rec["guest_info"] = guest
        return rec

    def room_record(self, rid, rm):
        """One entry of CmdReqwatchlRoomlist list_data (safe subset)."""
        q = rm.get("req", {})
        members = list(rm["members"])
        # gamer: one blob per member {pid, is_room_owner, side, enter_no,
        # game_no}; TaskRoomListPingManager keys its map room_id -> pid from
        # this, and the creator must find ITS OWN pid here (VZLN127 check).
        gamers = [{"pid": self.pid_of(ip),
                   "is_room_owner": "YES" if ip == rm["owner"] else "NO",
                   "side": rm.get("sides", {}).get(ip, "NONE"),
                   "enter_no": i, "game_no": i}
                  for i, ip in enumerate(members)]
        owner = self.player_for(rm["owner"]) or {"name": "PLAYER"}
        with self._lock:
            oid = dict(self.ident.get(rm["owner"]) or {})
        owner_pname = {"name": owner.get("name", "PLAYER")}
        if "npid" in oid:
            owner_pname["npid"] = oid["npid"]
        gameenv = rm.get("gameenv") or {
            "gametime": int(q.get("gametime") or 10), "injury": "YES",
            "ball_type": 0, "substitution": 3}
        return {
            "room_id": rid, "name": str(q.get("name") or "Room"),
            "status": "WAIT", "game_phase": rm.get("phase", "WAITING"),
            "gameenv": gameenv, "gamer": gamers, "owner_pname": owner_pname,
            "max_players": int(q.get("max_players") or 2),
            "gamer_num": len(rm["members"]),
            "room_user_count": len(rm["members"]),
            "is_passwd": "YES" if q.get("password") else "NO",
            "is_invite_limit": str(q.get("is_invite_limit") or "NO"),
            "is_anyplayers": str(q.get("is_anyplayers") or "NO"),
            "is_select_gk": str(q.get("is_select_gk") or "NO"),
            "vs_com": str(q.get("vs_com") or "PL_VS_PL"),
            "owner_lang": "US", "room_number": rm.get("number", rid),
            "game_rating_limit": str(q.get("game_rating_limit") or ""),
            "auto_start_num": int(q.get("auto_start_num") or 0),
            "xuid": 0, "xuid_one": "",
        }
        self.player_name = ""       # lan.ini player_name (default PlayerNN)
        self.conn_pid = {}          # connection id -> pid (best effort)

    # ------------------------------------------------------------------
    # players: one per PC (LAN IP), persisted in players.json
    #   player_data entry types (CmdGetPlayerlistResult @0x4018704):
    #   pid:int date:int point:int name:str match_num:int division:str rating:int
    PLAYERS_FILE = os.path.join(BASE, "players.json")

    @staticmethod
    def pid_for_ip(ip):
        try:
            a, b, c, d = [int(x) for x in ip.split(".")]
        except ValueError:
            return 100000
        return 100000 + c * 256 + d

    def load_players(self):
        try:
            with open(self.PLAYERS_FILE, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self.players = data
        except Exception:
            self.players = {}

    def _save_players(self):
        try:
            with open(self.PLAYERS_FILE, "w", encoding="utf-8") as f:
                json.dump(self.players, f, indent=1)
        except Exception as e:
            log("MAIN", "cannot save players.json: %s" % e)

    def player_for(self, ip):
        with self._lock:
            p = self.players.get(ip)
            return dict(p) if p else None

    def player_by_pid(self, pid):
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return None
        with self._lock:
            for p in self.players.values():
                if p.get("pid") == pid:
                    return dict(p)
        return None

    def create_player(self, ip, name):
        with self._lock:
            p = {"pid": self.pid_for_ip(ip), "name": str(name)[:32],
                 "date": int(time.time())}
            self.players[ip] = p
            self._save_players()
            return dict(p)

    @staticmethod
    def player_record(p):
        return {"pid": int(p["pid"]), "date": int(p.get("date", 0)),
                "point": 0, "name": p.get("name", "PLAYER"),
                "match_num": 0, "division": "1", "rating": 1000}

    def port_for(self, svrtype):
        return self.ports.get((svrtype or "").upper(), self.ports.get("GATE", 10000))

    def svrlist_types(self):
        """svrtype names to put in a CMD_GET_SVRLIST reply.

        `svrlist_types` is a comma separated list from lan.ini.  Empty means
        "only the type the client asked for" (the pre-2026-10-22e behaviour).
        Every entry points at this server, so listing extra types is harmless
        and stops the login flow from stalling when it looks up a service that
        we did not advertise (TaskConnectAccount / TaskConnectMenu).
        """
        return list(self.svrlist_type_list)

    def result_value(self):
        """Value for the `result` field of every reply.

        Must be the string "NOERR" (PES2017.exe 0x2617618).  CommandObjectMio
        (0x3559127) keeps waiting forever on an EMPTY result -- which is what
        the old integer 0 decoded to -- and treats any other string as an
        error code.  `result_str` in lan.ini can still override it for tests.
        """
        if self.result_str:
            return self.result_str
        return pes17_schema.SUCCESS


# All URL types the client knows, in enum order (table 0x26BBB30, names
# registered at 0x467DF11).  Index = position.  We serve every one as
# http://<host>:<port>/u/<index> -- the full list is 4 KB of msgpack, so the
# reply goes out zlib-compressed (~820 bytes, under the 0x400 frame limit).
class Session(object):
    """One ncl TCP connection: lets other threads push frames to it safely."""

    def __init__(self, n, conn, ip):
        self.n = n
        self.conn = conn
        self.ip = ip
        self.lock = threading.Lock()
        self.subs = {}          # watch msgid -> {"rqid", "seq", ...}
        self.after = []         # callables to run after the current reply
        self.cur_seq = 1
        self.alive = True
        self.in_room = False    # this connection created/joined a room

    def send_raw(self, data):
        with self.lock:
            if not self.alive:
                return False
            try:
                self.conn.sendall(data)
                return True
            except Exception as e:
                self.alive = False
                log("PUSH", "conn#%d send failed: %r" % (self.n, e))
                return False

    def send(self, obj, seq=1):
        for note in pes17_schema.coerce(obj):
            log("PUSH", "conn#%d schema: %s" % (self.n, note))
        pl = payload_encode(obj)
        out = frame_encode(0x60, seq, pl)
        log("PUSH", "conn#%d >> %r" % (self.n, obj))
        return self.send_raw(out)


def blob_dict(v):
    """Nested msgpack blob (received as a str/bytes field) -> dict, else {}."""
    try:
        if isinstance(v, str):
            v = v.encode("utf-8", "surrogateescape")
        if isinstance(v, (bytes, bytearray)):
            obj, _ = ncl_proto.unpackb(bytes(v))
            return obj if isinstance(obj, dict) else {}
    except Exception:
        pass
    return {}


def describe_sockaddr(a):
    """{'address_family':1,'sa_data':base64} -> 'ip:port' for logs."""
    import base64
    try:
        # NTL layout seen from the game: port(2, BE) pad(2) ipv4(4) pad(8)
        raw = base64.b64decode(a.get("sa_data") or "")
        port = struct.unpack(">H", raw[0:2])[0]
        return "%d.%d.%d.%d:%d" % (raw[4], raw[5], raw[6], raw[7], port)
    except Exception:
        return repr(a)


LAN_LOBBY_ID = 1
LAN_BLOCK_ID = 1

URL_TYPES = (
    "RANK RANK_BYID PC_SPEC DOWNLOAD DOWNLOAD_ANNOUNCE DOWNLOAD_DESC KONAMIID "
    "KONAMIID_ALTER GAMEID_AUTH EULA_PES COMMU_STATS COMMU_MEMBERS_LIST_VS "
    "HTTP_TEST PATCH_DL ADFILE BANNER LOGO RECORD P2PMATCH ML_GAMEPLAYERHISTORY "
    "ML_PRICERANKING ML_POPULARRANKING ML_GAINRANKING ML_DIVISIONRANKING "
    "ML_DIVISIONRANKING_BYID ML_RANKING ML_RANKING_PLAYER ML_RANKING_BYID "
    "ML_MARKET_PLAYER_PARAM ML_MARKET_PLAYER_PARAM_SIZE ML_RIVAL_RANK ML_SPIKE "
    "ML_ITEM AVATAR NICKNAME MYKONAMI WIDGET TOPMENU TOPINFO FLOW MYPES_AUTH "
    "MYPES_STATS MYPES_GAMEPLAN_IMPORT DIVISION_RANK DIVISION_RANK_BYID WEB_API "
    "LIVE_UPDATE MYCLUB_RANKING MYCLUB_RANKING_BYID EULA_MYCLUB "
    "MYCLUB_AGENT_BANNER DMM_TOP DMM_BODY AUTH_XSTS AUTH_STEAM EULA_STORE "
    "STEAM_STORE_START STEAM_STORE_END STEAM_ITEM_LIST STEAM_STORE_STATE"
).split()


EULA_TEXT = """PES 2017 LAN SERVER - TERMS OF USE

This is a private local network server for playing Pro Evolution Soccer 2017
with friends on the same network.

1. No data leaves your local network.
2. Player names and IDs are stored only on the host PC (players.json).
3. Press Accept to continue to online mode.
"""


EULA_MIN_LINES = 120     # see MenuAgreement note in the HTTP handler


def url_type_for_path(path):
    """'/u/9?x=1' -> 'EULA_PES' (None if not one of our URLs)."""
    try:
        parts = path.split("?", 1)[0].strip("/").split("/")
        if len(parts) == 2 and parts[0] == "u":
            return URL_TYPES[int(parts[1])]
    except (ValueError, IndexError):
        pass
    return None


def struct_blob(obj):
    """Encode a nested struct the way the client expects it inside arrays.

    The gate/NTL generated parsers treat every element of an object array as a
    *blob* (msgpack `str`/`bin`) whose payload is itself a msgpack document.
    See the long comment in NclTCP._build_response for the crash this avoids.
    """
    return ncl_proto.packb(obj)


class NclTCP(threading.Thread):
    """One TCP listener speaking the ncl protocol."""

    def __init__(self, cfg, port, label):
        super().__init__(daemon=True)
        self.cfg = cfg
        self.port = port
        self.label = label
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", port))
        self.sock.listen(32)
        self.alive = True

    def run(self):
        log("NCL", "%s listening on :%d" % (self.label, self.port))
        self.sock.settimeout(1.0)
        while self.alive:
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve, args=(conn, addr), daemon=True).start()

    def _serve(self, conn, addr):
        global _conn_n
        with self.cfg._lock:
            _conn_n += 1
            n = _conn_n
        conn.settimeout(600)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            _tl.local_ip = conn.getsockname()[0]
        except OSError:
            _tl.local_ip = None
        log("NCL", "%s conn#%d from %s:%d" % (self.label, n, addr[0], addr[1]))

        # Protocol probe.  ncl clients send the first frame immediately; the
        # legacy NETSCI lobby client waits for the "220 ..." banner.  Collect
        # at least 8 bytes (a frame header can arrive split across segments)
        # but never block a banner-only client for more than ~1.2 s.
        # NOTE: PES2017 itself can take well over a second before its first
        # frame (TaskConnectGate connects, then builds the request); a 1.2 s
        # probe misfired on 2026-11-11 (client got a text banner -> error
        # idgg2).  The NETSCI fallback is therefore opt-in (lan.ini netsci=1);
        # by default every connection is ncl and we simply wait for data.
        conn.settimeout(0.4)
        first = b""
        deadline = time.time() + (1.2 if getattr(self.cfg, "netsci", 0) else 0)
        while len(first) < 8 and time.time() < deadline:
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                continue
            except Exception:
                break
            if not chunk:
                break
            first += chunk
        conn.settimeout(600)

        if getattr(self.cfg, "netsci", 0):
            if not first:
                self._serve_netsci(conn, n, addr)
                return
            ln = peek_length(first)
            if ln is not None and not (0 < ln <= ncl_proto.MAX_PAYLOAD):
                self._serve_netsci(conn, n, addr, first)
                return

        buf = first
        raw = b""
        self.cfg.open_session(n, conn, addr[0])
        try:
            while True:
                # drain every complete frame already in the buffer first
                while True:
                    ln = peek_length(buf)
                    if ln is None or len(buf) < 24 + ln:
                        break
                    frame = buf[:24 + ln]
                    buf = buf[24 + ln:]
                    raw += frame
                    self._handle_frame(conn, n, addr, frame)
                try:
                    data = conn.recv(65536)
                except socket.timeout:
                    log("NCL", "conn#%d idle timeout" % n)
                    break
                if not data:
                    break
                buf += data
        except (ConnectionResetError, BrokenPipeError) as e:
            log("NCL", "conn#%d reset: %r" % (n, e))
        except Exception as e:
            log("NCL", "conn#%d error: %r" % (n, e))
        finally:
            sess = self.cfg.close_session(n)
            if sess is not None:
                sess.alive = False
                # a vanished menu connection leaves its room; tell the others
                if sess.in_room:
                    self.cfg.drop_from_room(addr[0])
            try:
                conn.close()
            except Exception:
                pass
            if raw:
                save_capture("ncl_tcp", "conn%d_%s" % (n, time.strftime("%H%M%S")), raw)
            log("NCL", "conn#%d closed (%dB)" % (n, len(raw)))

    # ------------------------------------------------------------------
    # legacy NETSCI lobby (plaintext FTP-like line protocol)
    # ------------------------------------------------------------------
    def _serve_netsci(self, conn, n, addr, pending=b""):
        log("NETSCI", "conn#%d -> NETSCI lobby mode" % n)
        try:
            conn.sendall(b"220 NETSCI Lobby Server\r\n")
            log("NETSCI", "conn#%d << banner" % n)
        except Exception:
            return
        buf = pending
        raw = pending
        try:
            while True:
                while b"\n" in buf:
                    line, _, buf = buf.partition(b"\n")
                    self._netsci_line(conn, n, line.rstrip(b"\r"))
                data = conn.recv(65536)
                if not data:
                    break
                raw += data
                buf += data
        except socket.timeout:
            log("NETSCI", "conn#%d idle timeout" % n)
        except Exception as e:
            log("NETSCI", "conn#%d error: %r" % (n, e))
        finally:
            try:
                conn.close()
            except Exception:
                pass
            if raw:
                save_capture("netsci_tcp", "conn%d_%s" % (n, time.strftime("%H%M%S")), raw)
            log("NETSCI", "conn#%d closed (%dB)" % (n, len(raw)))

    def _netsci_line(self, conn, n, line):
        s = line.decode("latin1", "replace")
        log("NETSCI", "conn#%d >> %r" % (n, s))
        up = s.upper()
        if up.startswith("QUIT"):
            reply = b"221 Bye\r\n"
        elif up.startswith("USER"):
            reply = b"331 Password required\r\n"
        elif up.startswith("PASS"):
            reply = b"230 Logged in\r\n"
        elif up.startswith("TYPE") or up.startswith("MODE") or up.startswith("PASV"):
            reply = b"200 OK\r\n"
        elif up.startswith("PCB"):
            reply = b"251 OK\r\n"
        else:
            reply = b"251 OK\r\n"
        try:
            conn.sendall(reply)
            log("NETSCI", "conn#%d << %r" % (n, reply))
        except Exception:
            pass

    # ------------------------------------------------------------------
    def _handle_frame(self, conn, n, addr, frame):
        try:
            f = frame_decode(frame)
        except FrameError as e:
            log("NCL", "conn#%d bad frame: %s\n%s" % (n, e, hexdump(frame)))
            return
        log("NCL", "conn#%d << cmd=0x%02x (%s) len=%d seq=%d md5=%s\n%s"
            % (n, f["cmd"], f["cmd_name"], f["length"], f["seq"],
               "ok" if f["md5_ok"] else "BAD(%s!=%s)" % (f["md5_wire"], f["md5_calc"]),
               hexdump(f["plain"])))

        req = None
        enc = "blowfish"
        try:
            req, mplen, typ, raw = payload_decode(f["payload"])
        except Exception as e1:
            # maybe an unencrypted (cmd 0x10 class) message
            try:
                raw = f["payload"]
                mplen = struct.unpack_from(">I", raw, 0)[0]
                req, _ = ncl_proto.unpackb(raw, 9)
                enc = "plain"
                log("NCL", "conn#%d payload not encrypted (%s), parsed as plain"
                    % (n, e1))
            except Exception as e2:
                log("NCL", "conn#%d cannot decode payload: %s / %s" % (n, e1, e2))
                return

        if not isinstance(req, dict):
            log("NCL", "conn#%d payload is not a map: %r" % (n, req))
            return

        log("NCL", "conn#%d REQUEST [%s] %r" % (n, enc, req))
        if req.get("msgid") == "CMD_SEND_GAME_RESULT":
            # The client's own netplay measurements for the match just played
            # (65535 / 16777215 / 4294967295 = "not measured").
            keys = ("error_code", "communication_time", "receive_idle_time",
                    "match_time", "match_hz_min", "match_hz_mean",
                    "match_hz_variance",
                    "input_delay_buffer_fatal_cond_determn_time_max",
                    # stops = frames frozen waiting for another PC's input
                    "match_stop_count_buffer_empty_in_mc_active",
                    "match_stop_count_self_buffer_empty_in_mc_active",
                    "input_delay_in_mc_active_mean",
                    "input_delay_in_mc_active_max",
                    "executed_command_count", "transport_rtt_mean",
                    "rx_packet_loss_rate_mean", "abnormalend_reason")
            log("MATCH", "conn#%d %s %s" % (n, addr[0] if addr else "?",
                " ".join("%s=%s" % (k, req.get(k)) for k in keys if k in req)))

        sess = self.cfg.sessions.get(n)
        if sess is not None:
            sess.cur_seq = f["seq"]
        resp = self._build_response(req, n, addr[0] if addr else "0.0.0.0")
        if resp is None:
            log("NCL", "conn#%d no response for %r" % (n, req.get("msgid")))
            self._run_after(sess)
            return

        notes = pes17_schema.coerce(resp)
        for note in notes:
            log("NCL", "conn#%d schema: %s" % (n, note))
        log("NCL", "conn#%d RESPONSE %r" % (n, resp))
        seq = f["seq"]
        smode = getattr(self.cfg, "reply_seq_mode", "echo") or "echo"
        if smode == "plus1":
            seq = (seq + 1) & 0xFFFFFFFF
        elif smode == "plus2":
            seq = (seq + 2) & 0xFFFFFFFF
        elif smode == "plus3":
            seq = (seq + 3) & 0xFFFFFFFF
        elif smode.startswith("fixed:"):
            seq = int(smode.split(":", 1)[1])
        rmode = getattr(self.cfg, "reply_rqid_mode", "echo") or "echo"
        if isinstance(resp.get("rqid"), int):
            if rmode == "plus1":
                resp["rqid"] = resp["rqid"] + 1
            elif rmode.startswith("fixed:"):
                resp["rqid"] = int(rmode.split(":", 1)[1])
        if seq != f["seq"]:
            log("NCL", "conn#%d reply seq %d -> %d (test knob)" % (n, f["seq"], seq))
        try:
            pl = payload_encode(resp, encrypt=(enc == "blowfish"))
            if len(pl) > ncl_proto.MAX_PAYLOAD:
                # NclMio::Decode (0x3B53630) rejects frames whose payload is
                # longer than 0x400 bytes -- the client would drop this reply.
                log("NCL", "conn#%d WARNING: payload %dB > 0x400, client will "
                    "reject it (trim the reply)" % (n, len(pl)))
            out = frame_encode(f["cmd"], seq, pl)
        except Exception as e:
            log("NCL", "conn#%d cannot encode response: %r" % (n, e))
            return
        d = getattr(self.cfg, "reply_delay_ms", 0) or 0
        if d:
            time.sleep(d / 1000.0)
        if sess is not None:
            sess.send_raw(out)          # same lock as server pushes
        else:
            conn.sendall(out)
        log("NCL", "conn#%d >> sent %dB (cmd=0x%02x)\n%s"
            % (n, len(out), f["cmd"], hexdump(out)))
        # pushes queued by the handler go out only after the reply itself
        self._run_after(sess)
        if getattr(self.cfg, "close_after_reply", 0):
            log("NCL", "conn#%d closing after reply (test knob)" % n)
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass

    @staticmethod
    def _run_after(sess):
        if sess is None:
            return
        todo, sess.after = sess.after, []
        for fn in todo:
            try:
                fn()
            except Exception as e:
                log("PUSH", "conn#%d push error: %r" % (sess.n, e))

    # ------------------------------------------------------------------
    def _build_response(self, req, n, peer_ip="0.0.0.0"):
        msgid = req.get("msgid") or ""
        rqid = req.get("rqid", 0)
        cfg = self.cfg
        r = {"msgid": msgid, "rqid": rqid, "result": cfg.result_value()}

        if msgid == "CMD_GET_SVRLIST":
            stype = (req.get("svrtype") or "GATE").upper()
            # The client normally asks for the type it is (svrtype:"GATE") but
            # later login tasks (TaskConnectAccount / TaskConnectMenu) look up
            # the account/menu server in this same list.  Every entry points
            # at this process, so we can safely advertise all of them.
            # Requested type first: a consumer that takes list[0] still gets a
            # GATE entry, exactly like the previous build.
            types = [stype] + [t for t in cfg.svrlist_types() if t != stype]
            # IMPORTANT: the client's generated Result parser iterates the
            # array and calls its msgpack decoder on every element, passing
            # element->len and element->ptr (see 0x400D2EC -> 0x3F9AC21).
            # So an element must be a *string/bin blob* holding a second
            # msgpack document, not a map.  Sending a map makes the parser
            # decode the map's entry array as msgpack (first byte 's' of
            # "svrtype" = 0x73 = fixint) and it then walks a NULL array:
            # crash at 0x400D353 (`mov eax,[edi]`).
            entries = []
            for t in types:
                entries.append(struct_blob({
                    "svrtype": t,
                    "svrport": cfg.port_for(t),
                    "svraddr": reply_ip(cfg),
                    "max_player_num": 100,
                    "player_num": 0,
                    "svrgid": cfg.svrgid,
                }))
            if getattr(cfg, "svrlist_empty", 0):
                entries = []
            r["server_num"] = len(entries)
            r["svrlist"] = entries
            log("NCL", "conn#%d server list %r -> %s:%d%s"
                % (n, types, reply_ip(cfg), cfg.port_for(stype),
                   "" if len(types) == 1 else " (+%d more entries)"
                   % (len(types) - 1)))

        elif msgid == "CMD_GET_SVRTIME":
            r["date"] = int(time.time())

        elif msgid == "CMD_GET_SERVER_ENV":
            # values the client reads at login; permissive defaults
            r.update({
                "normalend_all_rate_level": 0,
                "normalend_10_rate_level": 0,
                "manner_warning_at_login": 0,
                "manner_warning_at_result": 0,
                "ntl_allow_rtt_peak": 1000,
                "ntl_allow_rtt_avg": 500,
                # proto_opt is parsed by the client as JSON (jsoncpp) and then
                # indexed like an object ("P2P", "CS", ProtocolTransmission...).
                # "0" parses as an int -> Value::find on a non-object reads
                # the int as map pointer -> crash 0x2B5C355 ~10 s after a room
                # join.
                # 2026-11-12: "{}" then made TaskMatchSession state 6 fail
                # (0x352764d -> 0x3548468 -> 0x3574f68 needs root key "P2P"
                # (or "CS") whose value holds "OnlineSystem" with at least one
                # known key; parser 0x35748b9).  Level keys P2P_HIGH_LEVEL /
                # P2P_LOW_LEVEL / P2P_GIVE_UP_QUICKLY_LEVEL are optional
                # overrides.  VoiceChatEnable=false is the harmless key.
                "proto_opt": PROTO_OPT,
                "max_division": 10,
                "teamlobby_game_rating_border_normal": 0,
                "teamlobby_game_rating_border_hard": 0,
                "matching_retry_max": 3,
                "ps3_use_http_only": 0,
                "cheat_border_time": 0,
                "is_revision_check": 0,
                # The client's OWN defaults (cmd ctor 0x405cabf, verified):
                # what it uses when a key is absent.  The old 60s were
                # stricter than the game intends.
                "quality_check_wait_sec": 3600,
                "trigger_keep_alive": 1,
                "matchrejectpid_max": 3,
                "match_client_timeout_load_timeout": 180,
                "match_client_timeout_long_outofplay": 120,
                "match_client_timeout_init_not_end": 240,
                "match_client_timeout_cmd_lack": 180,
            })

        elif msgid == "CMD_GET_PLAYERINFO":
            p = cfg.player_by_pid(req.get("pid")) or cfg.player_for(peer_ip)
            name = (p or {}).get("name") or "PLAYER"
            r.update({
                "name": name,
                "xuid": "", "xuid_one": "",
                "manner": 100,
                "disconnect_rate": 0,
                "favoriteTeam": 0, "favoritePlayer": 0, "intro": "",
                "division": 1, "rating": 1000,
                "match_num": 0, "win_num": 0, "lose_num": 0, "draw_num": 0,
                "contWin_num": 0, "contWinMax_num": 0,
                "goal": 0, "lostGoal": 0,
                "list_num": 0, "compe_list": [],
            })

        elif msgid == "CMD_GET_SVRVERSION":
            # CommandObjectCmdGetSvrVersion::OnResult (0x350E5F8) only stores
            # these; TaskApplyLiveUpdate / TaskCheckEula compare them later.
            # Echo the client's own versions so nothing looks out of date.
            pv = str(req.get("patch_version") or "1.01.00")
            r["version"] = pv
            r["patch_version"] = pv
            r["dlc_version"] = str(req.get("dlc_version") or "0.00")
            r["livedata_version"] = str(req.get("livedata_version") or "")
            r["eula_version"] = "1"
            r["eula_myclub_version"] = "1"

        elif msgid == "CMD_GET_URLLIST":
            # The client resolves URLs by type with UrlTable::Get (0x354DDBA),
            # e.g. GAMEID_AUTH (TaskConnectAccount -> CMD_AUTH_STEAM over
            # HTTP), PC_SPEC (TaskSendPCSpec), EULA_PES (TaskGetEura),
            # LIVE_UPDATE.  Each element is a blob {"type": str, "url": str}.
            # Every URL points at our HTTP service (/u/<index>).
            base = "http://%s:%d/u/" % (reply_ip(cfg), cfg.http_port)
            ulist = [{"type": t, "url": base + str(i)}
                     for i, t in enumerate(URL_TYPES)]
            r["url_num"] = len(ulist)
            r["ulist"] = ulist

        elif msgid == "CMD_GET_CHALLENGECODE":
            r["challenge_code"] = "0000000000000000"

        elif msgid == "CMD_LOGIN":
            # result 0 = accepted; account_id only for CMD_AUTH_NPTICKET
            pass

        elif msgid == "CMD_AUTH_NPTICKET":
            r["account_id"] = "1000"

        elif msgid == "CMD_GET_PLAYERLIST":
            # Only the calling PC's own player (keyed by its LAN IP).  An empty
            # list makes TaskConnectAccount open MenuCreatingUserData, which
            # then sends CMD_CREATE_PLAYER {name}.
            p = cfg.player_for(peer_ip)
            if p is None and cfg.auto_player:
                # 2026-11-12: with an empty list the client opened
                # MenuCreatingUserData and crashed seconds later.  Create the
                # player server-side so that screen is skipped entirely.
                name = cfg.player_name or ("Player%s" % peer_ip.split(".")[-1])
                p = cfg.create_player(peer_ip, name)
                log("NCL", "conn#%d auto-created player %r" % (n, p))
            # player_data is ONE blob (a msgpack map), not a list: the parser
            # (0x4018704) decodes the field's raw bytes directly.  Sending a
            # list crashed the client at 0x4018B65 (2026-11-12).
            r["player_count"] = 1 if p else 0
            if p:
                r["player_data"] = cfg.player_record(p)
            log("NCL", "conn#%d player for %s: %r" % (n, peer_ip, p))

        elif msgid == "CMD_CREATE_PLAYER":
            p = cfg.create_player(peer_ip, req.get("name") or "PLAYER")
            log("NCL", "conn#%d created player %r for %s" % (n, p, peer_ip))

        elif msgid == "CMD_SET_CURRENTPLAYER":
            # keep the client's own identity blobs (npid = {handler:{data,
            # term, dummy, opt, reserved}}) to echo back in room member lists
            ident = {}
            rb = pes17_schema.raw_blob(req.get("npid"))
            if rb:
                ident["npid"] = rb
            for k in ("xuid", "xuid_one"):
                if k in req:
                    ident[k] = req[k]
            with cfg._lock:
                cfg.ident[peer_ip] = ident
            p = cfg.player_for(peer_ip)
            if p is None:
                p = cfg.create_player(peer_ip, req.get("name") or "PLAYER")
            log("NCL", "conn#%d current player %r (lang=%r)"
                % (n, p, req.get("lang")))
            # Ping-rating thresholds (see NETPLAY_DEFAULTS): without them
            # every room member's ping is rated 1 = red.  lan.ini:
            # np_green_ping / np_yellow_ping, netplay_params = 0 to omit.
            if cfg.netplay_params:
                r.update(cfg.netplay)
            # The real server also returns 'key'/'key_size' (session Blowfish
            # key).  The client only calls NclSystem::SetKey (0x3B4E6F0) when
            # key_size != 0 (0x3510634), and SetKey ignores sizes outside
            # 16..56, so omitting it keeps the built-in key: verified.

        elif msgid == "CMD_SEND_IPANDPORT_NTL":
            # Store the caller's NTL addresses; they are handed to the other
            # room members in CMD_REQWATCHL_ROOMPLAYERLIST_NTL / JOIN_ROOM_NTL.
            # host_addr / reflexive_addr / relayed_addr arrive as nested
            # msgpack blobs {address_family:int, sa_data:base64 sockaddr}.
            # Everything is kept as the RAW bytes the client sent and is
            # forwarded unchanged to the other room members (the client may
            # match these exactly, e.g. to find itself in the player list).
            ntl = {"ntl_nat_type": req.get("ntl_nat_type", 0)}
            for k in ("host_addr", "reflexive_addr", "relayed_addr", "xnaddr"):
                rb = pes17_schema.raw_blob(req.get(k))
                if rb:
                    ntl[k] = rb
            # xnaddr is itself a blob {ina, ina_online, port_online, ab_enet,
            # ab_online}; the member record also carries those at top level.
            for k, v in blob_dict(ntl.get("xnaddr")).items():
                if isinstance(v, int):
                    ntl[k] = v
            with cfg._lock:
                cfg.ntl[peer_ip] = ntl
            log("NCL", "conn#%d NTL addresses of %s: %s nat_type=%r" % (
                n, peer_ip, {k: describe_sockaddr(blob_dict(ntl.get(k)))
                             for k in ("host_addr", "reflexive_addr", "relayed_addr")},
                ntl["ntl_nat_type"]))

        # ---------------- Friendly Lobby ----------------
        # 2026-11-12: an empty CMD_GET_LOBBYLIST reply made the client show
        # "unable to send and receive data" and LEAVE_ONLINE_MODE.  Serve one
        # permanent LAN lobby.  lobby_list = list of blobs (CmdGetLobbylist
        # parser 0x3FCF67D): lobby_id:int name:str player_num:int
        # player_num_max:int gamerelay_index:int.
        elif msgid == "CMD_GET_LOBBYLIST":
            with cfg._lock:
                count = len(cfg.lobby_members)
            r["lobby_list_num"] = 1
            r["lobby_list"] = [{"lobby_id": LAN_LOBBY_ID, "name": "LAN Lobby",
                                "player_num": count, "player_num_max": 100,
                                "gamerelay_index": 0}]

        elif msgid == "CMD_JOIN_LOBBY":
            with cfg._lock:
                cfg.lobby_members[peer_ip] = time.time()
            r["gamerelay_web_url"] = ""
            log("NCL", "conn#%d %s joined lobby %r" % (n, peer_ip, req.get("lobby_id")))

        elif msgid == "CMD_GET_LOBBYINFO":
            r.update({"has_info": "NO", "title": "LAN Lobby",
                      "sentence_info": "", "sentence_intro": ""})

        elif msgid == "CMD_LEAVE_LOBBY":
            with cfg._lock:
                cfg.lobby_members.pop(peer_ip, None)

        # Lobby "blocks" (sub-areas).  An empty CMD_GET_BLOCKLIST made the
        # client leave the lobby 3 s later with "unable to send and receive
        # data" (2026-11-12).  bklist = list of blobs
        # {name:str, player_num:int, max_player_num:int, block_id:int}.
        elif msgid == "CMD_GET_BLOCKLIST":
            with cfg._lock:
                count = len(cfg.block_members)
            r["count"] = 1
            r["bklist"] = [{"name": "LAN", "player_num": count,
                            "max_player_num": 100, "block_id": LAN_BLOCK_ID}]

        elif msgid == "CMD_JOIN_BLOCK":
            with cfg._lock:
                cfg.block_members[peer_ip] = time.time()
            log("NCL", "conn#%d %s joined block %r" % (n, peer_ip, req.get("block_id")))

        elif msgid == "CMD_LEAVE_BLOCK":
            with cfg._lock:
                cfg.block_members.pop(peer_ip, None)

        elif msgid == "CMD_REQWATCH_BLOCK":
            with cfg._lock:
                count = len(cfg.block_members)
            # block: ONE blob {block_id, block_user_count}
            r["block"] = {"block_id": LAN_BLOCK_ID, "block_user_count": count}

        # "watch list" commands: list_type is one of ADD / DEL / UPDATE
        # (strings at 0x20C2D6C); the first reply is the current list as ADD.
        elif msgid == "CMD_REQWATCHL_BLOCK_MATCH_LIST":
            r.update({"list_type": "ADD", "list_num": 0,
                      "list_key_name": "room_id", "list_data": []})
            cfg.subscribe(n, msgid, rqid)

        elif msgid == "CMD_REQWATCHL_ROOMLIST":
            # list_data: one blob per open room (CmdReqwatchlRoomlist parser
            # 0x3F77683).  Only fields we can fill safely are sent.
            with cfg._lock:
                rooms = [(rid, dict(rm)) for rid, rm in sorted(cfg.rooms.items())]
            data = [cfg.room_record(rid, rm) for rid, rm in rooms]
            r.update({"list_type": "ADD", "list_num": len(data),
                      "list_key_name": "room_id", "list_data": data})
            cfg.subscribe(n, msgid, rqid)
            log("NCL", "conn#%d room list: %s (watching)" % (n, [d["room_id"] for d in data]))

        elif msgid == "CMD_CREATEJOIN_ROOM":
            with cfg._lock:
                cfg.next_room_id += 1
                room_id = cfg.next_room_id
                cfg.leave_room_locked(peer_ip)
                cfg.rooms[room_id] = {"owner": peer_ip, "req": dict(req),
                                      "members": [peer_ip], "number": room_id - 1000,
                                      # Free (1v1) rooms send 2 (0x35009fc);
                                      # LobbyMulti rooms send more (0x35006b2)
                                      "max_players": int(req.get("max_players") or 2),
                                      "guests": {}}
                cfg.room_of[peer_ip] = room_id
            r["room_id"] = room_id
            cfg.mark_in_room(n, True)
            # tell every room-list watcher (including the creator itself)
            cfg.after_reply(n, lambda rid=room_id: cfg.push_room_list("ADD", rid))
            log("NCL", "conn#%d %s created room %d %r (max %r)"
                % (n, peer_ip, room_id, req.get("name"), req.get("max_players")))

        elif msgid == "CMD_SET_GAMEENV":
            rb = pes17_schema.raw_blob(req.get("game_env"))
            with cfg._lock:
                rid = cfg.room_of.get(peer_ip)
                if rid in cfg.rooms and rb:
                    cfg.rooms[rid]["gameenv"] = rb
            if rid in cfg.rooms:
                cfg.after_reply(n, lambda rid=rid: cfg.push_room_list("UPDATE", rid))

        elif msgid in ("CMD_SEND_SYSTEM_NOTICE", "CMD_SEND_NOTICE"):
            watch = msgid.replace("CMD_SEND_", "CMD_WATCH_")
            pids = req.get("pid_list") or []
            data = req.get("data") or ""
            cfg.after_reply(n, lambda w=watch, p=list(pids), d=data:
                            cfg.push_notice(w, p, d))

        # 2026-11-12: owner presses [Start Match] -> CMD_SET_GAMEMEMBER (no
        # fields).  Room phases (strings near 0x1DE9490): WAITING SETENV GAME
        # RESULT DISCONWAIT RESULTWAIT FORFEITEDGAME RESULTRETURNWAIT.  Move the
        # room to SETENV and push the room-list UPDATE (game_phase) to watchers.
        # Errors defined for it: ERR_NOTINROOM ERR_NOTROOMOWNER
        # ERR_PLAYERISNOTENOUGH ERR_ROOMNOTFOUND ERR_ROOMSTATNOTMATCH.
        elif msgid == "CMD_SET_GAMEMEMBER":
            with cfg._lock:
                rid = cfg.room_of.get(peer_ip)
                rm = cfg.rooms.get(rid)
                if rm is None:
                    r["result"] = "ERR_NOTINROOM"
                elif len(rm["members"]) < 2:
                    r["result"] = "ERR_PLAYERISNOTENOUGH"
            # 2026-11-16: the owner sends this once EVERY member has entered
            # (0x346f44a gates on 0x34631c3 = all "entered" flags, fed by
            # CMD_WATCH_ENTRY_GAME gameNum>=0).  When all entries are TRUE,
            # move the room to SETENV and tell both clients (WATCH_ROOMSTATE).
            # Earlier builds saw it ~1 s after a join only because gameNum=0
            # made every member look entered; that case is ignored here.
            all_in = (rm is not None and len(rm["members"]) >= 2 and
                      all(rm.get("entries", {}).get(ip) == "TRUE"
                          for ip in rm["members"]))
            if all_in and r["result"] == pes17_schema.SUCCESS:
                with cfg._lock:
                    rm["phase"] = "SETENV"
                cfg.after_reply(n, lambda rid=rid: (
                    cfg.push_roomstate(rid, "SETENV"),
                    cfg.push_room_list("UPDATE", rid)))
            log("NCL", "conn#%d set gamemember room %r -> %s" % (n, rid, r["result"]))

        # 2026-11-15: each member sends CMD_ENTRY_GAME {entry, side} right
        # after entering the room (owner HOME, guest AWAY).  Response fields
        # (schema 0x22146a0): result, entryflag, gameNum.  Record the side and
        # push it to everyone in the room (ROOMPLAYERLIST UPDATE + room list).
        elif msgid == "CMD_ENTRY_GAME":
            side = str(req.get("side") or "NONE")
            entry = str(req.get("entry") or "FALSE")
            with cfg._lock:
                rid = cfg.room_of.get(peer_ip)
                rm = cfg.rooms.get(rid)
                if rm is not None:
                    rm.setdefault("sides", {})[peer_ip] = side
                    rm.setdefault("entries", {})[peer_ip] = entry
            if rm is None:
                r["result"] = "ERR_ROOMNOTFOUND"
            else:
                r["entryflag"] = entry
                # gameNum >= 0 means "entered" to the game; -1 = not yet
                # (a 0 here made [Start Match] a silent no-op: 0x31f058d).
                r["gameNum"] = 0 if entry == "TRUE" else -1
                cfg.after_reply(n, lambda rid=rid, ip=peer_ip: (
                    cfg.push_room_players(rid, "UPDATE", [ip]),
                    cfg.push_room_list("UPDATE", rid),
                    cfg.push_entry_game(rid)))
            log("NCL", "conn#%d entry_game room %r side=%s entry=%s -> %s"
                % (n, rid, side, entry, r["result"]))

        # 2026-11-16: guest player (extra local controller).  Request
        # (CommandObjectCmdSetGuestAdd/Del, builder 0x34da754): has_guestplayer
        # YES/NO plus TOP-LEVEL name, is_platform_guest, guest_xuid,
        # guest_xuid_one; result has no fields.  Store it and push the member
        # UPDATE so every PC sees has_guest/guest_info (consumer 0x34e11db).
        # ---- MOM lobby (Online menu item "02_mom", ONLINE_MOM_LOBBY) ----
        # Static RE 2026-11-16 (jester.md / scratchpad haiku_mom*.md): these
        # 4+2 msgids are sent only by the MOM path.  Their exact semantics are
        # NOT known yet; the replies below are best-effort so a real test gets
        # as far as possible and the log shows what the client sends.
        elif msgid == "CMD_GET_GAMERELAY":
            # Handler 0x34e8b3d reads gamerelay_index / ip_addr / port /
            # sg_identifier and then connects to a "game relay".  We point it
            # at our RelayProbe listener, which only LOGS what arrives.
            # Debugger 2026-11-17: with these fields only at the top level the
            # client stored ip "NotImplement" / port 0 (its defaults) and
            # MultiplaySessionStrategyCsClient failed on inet_addr.  The schema
            # flattens nested blobs (cf. lobby_list), so the relay record lives
            # INSIDE the `gamerelay` blob.  Top-level copies are kept (harmless).
            relay = {"gamerelay_index": 0, "ip_addr": reply_ip(cfg),
                     "port": getattr(cfg, "relay_port", 10010),
                     "sg_identifier": "LAN", "grid": 0}
            r.update(relay)
            r["gamerelay"] = dict(relay)
            r["game_sycom"] = ""
            log("MOM", "conn#%d GET_GAMERELAY pid=%r -> relay probe %s:%d"
                % (n, req.get("pid"), reply_ip(cfg), getattr(cfg, "relay_port", 10010)))
        elif msgid == "CMD_GET_GAMERELAY_QUALITYCHECKLIST":
            relay = {"gamerelay_index": 0, "ip_addr": reply_ip(cfg),
                     "port": getattr(cfg, "relay_port", 10010),
                     "sg_identifier": "LAN", "grid": 0}
            r.update(relay)
            r.update({"quality_check_data_list": [dict(relay)],
                      "quality_check_data_num": 1,
                      "quality_threshold_1": 0, "quality_threshold_2": 0})
            log("MOM", "conn#%d GET_GAMERELAY_QUALITYCHECKLIST" % n)
        elif msgid in ("CMD_SET_GAMERELAY_ERROR", "CMD_SET_GAMERELAY_QUALITY",
                       "CMD_SET_GAMERELAY_MATCH_QUALITY",
                       "CMD_SET_GAMERELAY_CHECK_RES"):
            log("MOM", "conn#%d %s fields=%r" % (n, msgid, {
                k: v for k, v in req.items() if k not in ("msgid", "rqid", "client")}))
        elif msgid == "CMD_SET_ROOM_OPTION":
            # builder 0x34dfc73: pid, name, password, is_anyplayers,
            # auto_start_num, game_rating_limit; result is empty.
            with cfg._lock:
                rid = cfg.room_of.get(peer_ip)
                rm = cfg.rooms.get(rid)
                if rm is not None:
                    rm["room_option"] = {k: req.get(k) for k in (
                        "name", "password", "is_anyplayers", "auto_start_num",
                        "game_rating_limit")}
            log("MOM", "conn#%d SET_ROOM_OPTION room %r name=%r auto_start_num=%r"
                " is_anyplayers=%r" % (n, rid, req.get("name"),
                                       req.get("auto_start_num"), req.get("is_anyplayers")))
        elif msgid == "CMD_WATCH_DECIDE_GAMEENV":
            # Reply handler 0x350c084 reads game_env (blob) at cmd+0x15c; its
            # keys are unknown, so game_env is omitted and the scalars are 0.
            r.update({"gametime": 0, "injury": "", "ball_type": 0,
                      "substitution": 0})
            log("MOM", "conn#%d WATCH_DECIDE_GAMEENV (game_env unknown -> empty)" % n)

        elif msgid == "CMD_SET_GUEST":
            add = str(req.get("has_guestplayer") or "NO").upper() == "YES"
            gi = blob_dict(req.get("guest_info"))
            with cfg._lock:
                rid = cfg.room_of.get(peer_ip)
                rm = cfg.rooms.get(rid)
                if rm is not None:
                    if add:
                        rm.setdefault("guests", {})[peer_ip] = {
                            "name": str(req.get("name") or gi.get("name") or "GUEST"),
                            "is_platform_guest": str(req.get("is_platform_guest")
                                                     or gi.get("is_platform_guest") or "NO"),
                            "guest_xuid": int(req.get("guest_xuid") or gi.get("guest_xuid") or 0),
                            "guest_xuid_one": str(req.get("guest_xuid_one")
                                                  or gi.get("guest_xuid_one") or ""),
                        }
                    else:
                        rm.setdefault("guests", {}).pop(peer_ip, None)
            if rm is None:
                r["result"] = "ERR_NOTINROOM"
            else:
                cfg.after_reply(n, lambda rid=rid, ip=peer_ip: (
                    cfg.push_room_players(rid, "UPDATE", [ip]),
                    cfg.push_room_list("UPDATE", rid)))
            log("NCL", "conn#%d set guest room %r %s -> %s"
                % (n, rid, "ADD" if add else "DEL", r["result"]))

        # Host's per-player sides {pid, side, sideLeader} (builder 0x351a7ae).
        # No WATCH message carries envlist, so other PCs learn the sides from
        # a member UPDATE (room_member_record "side").
        elif msgid == "CMD_SET_GAMEMEMBERENV":
            changed = []
            with cfg._lock:
                rid = cfg.room_of.get(peer_ip)
                rm = cfg.rooms.get(rid)
                members = list(rm["members"]) if rm is not None else []
            # pid_of() takes cfg._lock itself (not re-entrant): resolve first
            by_pid = {cfg.pid_of(ip): ip for ip in members}
            with cfg._lock:
                if rm is not None:
                    for item in req.get("envlist") or []:
                        e = item if isinstance(item, dict) else blob_dict(item)
                        ip = by_pid.get(int(e.get("pid") or 0))
                        side = str(e.get("side") or "")
                        if ip and side and rm.setdefault("sides", {}).get(ip) != side:
                            rm["sides"][ip] = side
                            changed.append(ip)
            if rm is None:
                r["result"] = "ERR_NOTINROOM"
            elif changed:
                cfg.after_reply(n, lambda rid=rid, ips=list(changed): (
                    cfg.push_room_players(rid, "UPDATE", ips),
                    cfg.push_room_list("UPDATE", rid)))
            log("NCL", "conn#%d set gamememberenv room %r sides changed %d -> %s"
                % (n, rid, len(changed), r["result"]))

        elif msgid == "CMD_CHANGE_GAMEPHASE":
            ph = str(req.get("phase") or "")
            with cfg._lock:
                rid = cfg.room_of.get(peer_ip)
                rm = cfg.rooms.get(rid)
                if rm is not None and ph:
                    rm["phase"] = ph
            if rm is not None and ph:
                cfg.after_reply(n, lambda rid=rid, ph=ph: (
                    cfg.push_roomstate(rid, ph),
                    cfg.push_room_list("UPDATE", rid)))
            log("NCL", "conn#%d room %r phase -> %r (gtimer=%r)" % (n, rid, ph, req.get("gtimer")))

        elif msgid == "CMD_JOIN_ROOM_NTL":
            # Second player joins: reply carries the owner (room_owner = ONE
            # blob with name/pid/addresses) -- parser 0x3FD768F.
            try:
                room_id = int(req.get("room_id") or 0)
            except ValueError:
                room_id = 0
            full = False
            with cfg._lock:
                rm = cfg.rooms.get(room_id)
                if (rm is not None and peer_ip not in rm["members"]
                        and len(rm["members"]) >= int(rm.get("max_players") or 2)):
                    full = True             # checked BEFORE adding the joiner
                elif rm is not None and peer_ip not in rm["members"]:
                    cfg.leave_room_locked(peer_ip)
                    rm["members"].append(peer_ip)
                    rm["entries"] = {}      # new line-up: nobody entered yet
                    cfg.room_of[peer_ip] = room_id
                owner = rm["owner"] if rm else None
            if rm is None:
                r["result"] = "ERR_ROOMNOTFOUND"
            elif full:
                r["result"] = "ERR_ROOMISFULL"      # string in PES2017.exe
            else:
                r["room_owner"] = cfg.room_member_record(owner, 0, True)
                r["room_stat"] = "WAIT"
                cfg.mark_in_room(n, True)
                # new member -> room player list ADD + room list UPDATE
                cfg.after_reply(n, lambda rid=room_id, ip=peer_ip: (
                    cfg.push_room_players(rid, "ADD", [ip]),
                    cfg.push_room_list("UPDATE", rid)))
            log("NCL", "conn#%d %s join room %d -> %s" % (n, peer_ip, room_id, r["result"]))

        elif msgid == "CMD_REQWATCHL_ROOMPLAYERLIST_NTL":
            # 2026-11-12: an empty reply here made the room owner leave with
            # error VZLN127.  list_data = one blob per member with the NTL
            # addresses each client registered via CMD_SEND_IPANDPORT_NTL
            # (parser 0x3F73023; host/reflexive/relayed_addr are ONE blob each).
            with cfg._lock:
                rid = cfg.room_of.get(peer_ip)
                try:
                    rid = int(req.get("room_id") or rid or 0)
                except ValueError:
                    pass
                rm = cfg.rooms.get(rid)
                members = list(rm["members"]) if rm else []
                owner = rm["owner"] if rm else None
            data = [cfg.room_member_record(ip, i, ip == owner)
                    for i, ip in enumerate(members)]
            r.update({"list_type": "ADD", "list_num": len(data),
                      "list_key_name": "pid", "list_data": data})
            cfg.subscribe(n, msgid, rqid, room_id=rid)
            log("NCL", "conn#%d room %s players: %s" % (n, rid, [(d["pid"], d["name"]) for d in data]))

        elif msgid == "CMD_LEAVE_ROOM":
            cfg.after_reply(n, lambda ip=peer_ip: cfg.drop_from_room(ip))
            with cfg._lock:
                s = cfg.sessions.get(n)
                if s is not None:
                    s.subs.pop("CMD_REQWATCHL_ROOMPLAYERLIST_NTL", None)
                    s.in_room = False
            log("NCL", "conn#%d %s left room (error_code=%r)" % (n, peer_ip, req.get("error_code")))

        elif msgid == "CMD_GET_MANNER_WARN":
            r["warn_kind"] = 0

        elif msgid == "CMD_START_MATCHING":
            pid = str(req.get("pid") or "")
            with cfg._lock:
                cfg.match_queue = [e for e in cfg.match_queue if e["pid"] != pid]
                cfg.match_queue.append({"pid": pid, "req": dict(req), "t": time.time()})
                qlen = len(cfg.match_queue)
            log("NCL", "conn#%d matching queue: pid=%r order=%d (type=%r)"
                % (n, pid, qlen, req.get("matching_type")))

        elif msgid == "CMD_WATCH_MATCHING":
            with cfg._lock:
                q = list(cfg.match_queue)
            members = []
            if cfg.pairing and len(q) >= 2:
                for e in q[:2]:
                    src = e["req"]
                    m = {"pid": e["pid"], "pname": src.get("pname") or e["pid"]}
                    for k in ("host_addr", "reflexive_addr", "relayed_addr",
                              "ntl_nat_type", "has_guestplayer", "xsession_info",
                              "xnkid_ab", "xnkey_ab", "ina", "ina_online",
                              "port_online", "ab_enet", "ab_online", "xuid"):
                        if k in src:
                            m[k] = src[k]
                    members.append(m)
            r["player_num"] = len(members)
            r["member"] = [struct_blob(m) for m in members]
            r["matching_order"] = 0
            r["is_owner"] = 1 if members else 0
            if members:
                log("NCL", "conn#%d MATCH! handing out %d member(s): %s"
                    % (n, len(members), [m["pid"] for m in members]))

        elif msgid == "CMD_CANCEL_MATCHING":
            pid = str(req.get("pid") or "")
            with cfg._lock:
                cfg.match_queue = [e for e in cfg.match_queue if e["pid"] != pid]
            log("NCL", "conn#%d matching cancelled pid=%r" % (n, pid))

        elif msgid == "CMD_GET_GAME_TEAM_LIST":
            r["team_count"] = 0
            r["team_list"] = []

        elif msgid == "CMD_DISCONNECT":
            log("NCL", "conn#%d client sent CMD_DISCONNECT (logoutstat=%r)"
                % (n, req.get("logoutstat")))
            return None

        return r


def f_payload_preview(obj):
    try:
        return ncl_proto.packb(obj)
    except Exception:
        return repr(obj).encode()


class NclUDP(threading.Thread):
    """Gate UDP listener.

    The original service used both TCP and UDP on 10000.  Nothing proves the
    client needs UDP, but logging it costs nothing and may explain a stall.
    Datagrams that happen to be complete ncl frames get a normal reply.
    """

    def __init__(self, cfg, port):
        super().__init__(daemon=True)
        self.cfg = cfg
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", port))
        self.sock.settimeout(0.5)
        self.alive = True

    def run(self):
        log("UDP", "listening on :%d" % self.port)
        holder = type("CfgHolder", (), {"cfg": self.cfg})()
        while self.alive:
            try:
                data, addr = self.sock.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            log("UDP", "%s:%d %dB\n%s"
                % (addr[0], addr[1], len(data), hexdump(data)))
            save_capture("ncl_udp", "%s_%d_%s" % (addr[0], addr[1], time.strftime("%H%M%S")), data)
            try:
                f = frame_decode(data)
                req, _, _, _ = payload_decode(f["payload"])
                log("UDP", "decoded cmd=0x%02x %r" % (f["cmd"], req))
                resp = NclTCP._build_response(holder, req, 0)
                if resp is not None:
                    pes17_schema.coerce(resp)
                    out = frame_encode(f["cmd"], f["seq"], payload_encode(resp))
                    self.sock.sendto(out, addr)
                    log("UDP", "-> %dB to %s:%d" % (len(out), addr[0], addr[1]))
            except Exception:
                pass



# ==========================================================================
# HTTP (GateInfo / info service / trial save)
# ==========================================================================

GATEINFO_DEFAULT = {
    "code": 0,
    "data": {
        "gate": [{"ip": "127.0.0.1", "port": 10000}],
        "stun": [{"ip": "127.0.0.1", "port": 3478}],
        "version": "1",
    },
}


class HttpHandler(socketserver.BaseRequestHandler):
    def _read_body(self, n):
        if n <= 0:
            return b""
        chunks = []
        got = 0
        while got < n:
            try:
                chunk = self.request.recv(min(65536, n - got))
            except Exception:
                break
            if not chunk:
                break
            chunks.append(chunk)
            got += len(chunk)
        return b"".join(chunks)

    def _respond(self, code, body, ctype="application/json"):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        head = ("HTTP/1.1 %d %s\r\n"
                "Content-Type: %s\r\n"
                "Content-Length: %d\r\n"
                "Connection: close\r\n\r\n") % (
            code, "OK" if code == 200 else "ERR", ctype, len(body))
        self.request.sendall(head.encode() + body)

    def handle(self):
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                head += chunk
                if len(head) > 1 << 20:
                    return
            headerpart, _, rest = head.partition(b"\r\n\r\n")
            lines = headerpart.decode("latin1").split("\r\n")
            reqline = lines[0]
            headers = {}
            for l in lines[1:]:
                if ":" in l:
                    k, v = l.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            method, path, _ = reqline.split(" ", 2)
            try:
                clen = int(headers.get("content-length", 0) or 0)
            except ValueError:
                clen = 0
            body = rest + self._read_body(clen - len(rest) if clen > len(rest) else 0)
            log("HTTP", "%s %s from %s" % (method, path, self.client_address[0]))
            if body:
                log("HTTP", "    body %dB:\n%s" % (len(body), hexdump(body)))

            p = path.lower()
            utype = url_type_for_path(path)
            if utype:
                log("HTTP", "    URL type %s" % utype)
            form = _parse_form(body)
            if form.get("msgid", "").startswith("CMD_"):
                # ncl HTTP commands (CmdAuthSteamHttpCodec & co.): the body
                # is "msgid=CMD_AUTH_STEAM&rqid=N&urltype=AUTH_STEAM&ticket=
                # ...&steamid=...&package_type=DEFAULT".  The Result parser
                # (0x4059E0B) reads msgid / rqid / result from a JSON object;
                # result must be "NOERR" like on the TCP side.
                try:
                    rqid = int(form.get("rqid", "0") or 0)
                except ValueError:
                    rqid = 0
                reply = {"msgid": form["msgid"], "rqid": rqid,
                         "result": pes17_schema.SUCCESS}
                # Fill every scalar field the client's JSON parser knows
                # (missing string fields can be read as NULL -> crash).
                for k, v in pes17_schema.http_defaults(form["msgid"]).items():
                    reply.setdefault(k, v)
                log("HTTP", "ncl HTTP command %s fields=%s -> NOERR"
                    % (form["msgid"], sorted(form)))
                self._respond(200, json.dumps(reply).encode())
            elif "konami_id" in form or (utype == "GAMEID_AUTH"
                                       and not form.get("msgid")):
                # KONAMI ID login (MenuKonamiId -> TaskConnectAccount).  Body:
                # "konami_id=..&passwd=..&type=0|1".  Reply parser 0x355765C:
                # sscanf_s("%d") on line 0 -> 1 = OK (-102 is also accepted);
                # then three text lines stored at +0x240, +0x224, +0x25C which
                # must all be non-empty (status 0), else the client shows an
                # error dialog.  Any id/password is accepted on the LAN.
                kid = (form.get("konami_id") or "lan").strip() or "lan"
                gid = "%d" % (100000 + (zlib.crc32(kid.encode()) % 900000))
                text = "1\n%s\n%s\n%s\n" % (gid, kid, "LAN%s" % gid)
                log("HTTP", "KONAMI ID login %r (type=%s) -> accepted as %s"
                    % (kid, form.get("type"), gid))
                self._respond(200, text.encode(), "text/plain")
            elif utype in ("EULA_PES", "EULA_MYCLUB", "EULA_STORE"):
                # TaskGetEula (OnlineLoginTaskGetEula.cpp) downloads this into
                # a 64 KB buffer, rejects an empty body, stores it and hands it
                # to MenuAgreement.  Serve a real multi-line text (eula.txt
                # next to the server overrides it) instead of "ok".
                text = EULA_TEXT
                f = os.path.join(BASE, "eula.txt")
                if os.path.exists(f):
                    with open(f, "rb") as fh:
                        text = fh.read().decode("utf-8", "replace")
                # Plain "\n" line ends: MenuAgreement's page splitter
                # (0x33A4094) maps laid-out glyph positions back to byte
                # offsets and copies end-start bytes; a byte the layout engine
                # does not count (e.g. '\r') can make that length negative ->
                # huge std::string allocation -> crash at 0x2BCBE9A (seen
                # 2026-11-12, fault offset 0x027CBE9A).
                text = text.replace("\r\n", "\n").replace("\r", "\n")
                # CRASH ROOT CAUSE (crash dump 2026-11-12): MenuAgreement's
                # display loop (0x3421EA4) fills its N visible text slots with
                # lines[scroll + i] (0x3422048) WITHOUT checking the line count.
                # Konami's real EULA is long; a short text makes it read past
                # the end of the line vector -> garbage std::string -> crash at
                # 0x2BCBE9A.  So always send plenty of lines.
                lines = [l if l.strip() else " "
                         for l in text.rstrip("\n").split("\n")]
                n = 0
                while len(lines) < EULA_MIN_LINES:
                    n += 1
                    lines.append("-" if n % 2 else
                                 "(LAN server terms, line %d)" % len(lines))
                text = "\n".join(lines) + "\n"
                body2 = text.encode("utf-8")
                # TaskGetEula downloads into a 64 KB buffer inside the task
                # object and then strlen()s it (0x3422975); nothing visible
                # NUL-terminates the received bytes.  Two runs crashed right
                # after this download, so end the body with an explicit NUL.
                body2 += b"\0"
                log("HTTP", "-> 200 %s text (%dB)" % (utype, len(body2)))
                self._respond(200, body2, "text/plain; charset=utf-8")
            elif "gateinfo" in p or p.endswith("/gi.php"):
                resp = self._gateinfo()
                log("HTTP", "-> 200 gateinfo (%dB)" % len(resp))
                self._respond(200, resp)
            elif "/info/" in p and p.endswith(".txt"):
                body2 = json.dumps({"version": "1.0", "result": 0}).encode()
                log("HTTP", "-> 200 info txt (%dB)" % len(body2))
                self._respond(200, body2, "text/plain")
            elif "get_save_url" in p or p.endswith("/save.php"):
                log("HTTP", "-> 200 save url (empty)")
                self._respond(200, b"", "text/plain")
            else:
                log("HTTP", "-> 200 generic")
                self._respond(200, b"ok", "text/plain")
        except Exception as e:
            log("HTTP", "handler error: %r" % e)

    def _gateinfo(self):
        f = os.path.join(BASE, "gateinfo.json")
        if os.path.exists(f):
            with open(f, "rb") as fh:
                return fh.read()
        gi = json.loads(json.dumps(GATEINFO_DEFAULT))
        self.server._fix_self(gi)
        return json.dumps(gi).encode()


def _parse_form(body):
    """application/x-www-form-urlencoded body -> dict (last value wins)."""
    try:
        from urllib.parse import parse_qsl
        text = body.decode("latin1") if isinstance(body, bytes) else (body or "")
        if "=" not in text or text.lstrip().startswith(("{", "req=")):
            return {}
        return dict(parse_qsl(text, keep_blank_values=True))
    except Exception:
        return {}


class HTTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port, self_ip):
        super().__init__(("0.0.0.0", port), HttpHandler)
        self._self_ip = self_ip

    def _fix_self(self, gi):
        try:
            for e in gi.get("data", {}).get("gate", []):
                e["ip"] = self._self_ip
            for e in gi.get("data", {}).get("stun", []):
                e["ip"] = self._self_ip
        except Exception:
            pass


# ==========================================================================
# STUN
# ==========================================================================

MAGIC = 0x2112A442
SOFTWARE = b"NTL 1.8.4b-Windows"
CHANGED_PORT = 3479


def stun_reply(data, src_ip, src_port, local_ip, local_port):
    """Binding response for the PES STUN client.

    Handles both header layouts, since the game predates RFC 5389:

        RFC 5389 : type | len | magic 0x2112A442 | 12 byte txid  (20 bytes)
        RFC 3489 : type | len | 16 byte txid                     (20 bytes)

    Attributes returned: MAPPED-ADDRESS, SOURCE-ADDRESS,
    CHANGED-ADDRESS, XOR-MAPPED-ADDRESS and SOFTWARE.
    """
    if len(data) < 20:
        return None
    mtype, mlen = struct.unpack(">HH", data[:4])
    if mlen % 4 or 20 + mlen != len(data):
        return None
    if mtype != 0x0001:                      # only Binding Requests
        return None

    cookie = data[4:8]
    if cookie == struct.pack(">I", MAGIC):
        txid = data[8:20]
        hdr = cookie + txid
        is_5389 = True
    else:
        txid = data[4:20]
        hdr = txid
        is_5389 = False

    ip4 = socket.inet_aton(src_ip)
    lip4 = socket.inet_aton(local_ip)
    cookie32 = struct.pack(">I", MAGIC)

    def attr_xor_mapped(ip, port):
        xport = port ^ (MAGIC >> 16)
        if is_5389:
            # XOR against the magic cookie (RFC 5389 section 15.2)
            xip = bytes(a ^ b for a, b in zip(ip, cookie32))
        else:
            xip = bytes(a ^ b for a, b in zip(ip, hdr[:4]))
        return (struct.pack(">HH", 0x0020, 8) + bytes([0, 1]) +
                struct.pack(">H", xport & 0xFFFF) + xip)

    def attr_mapped(t, ip, port):
        return (struct.pack(">HH", t, 8) + bytes([0, 1]) +
                struct.pack(">H", port) + ip)

    def attr_software(text):
        pad = (4 - len(text) % 4) % 4
        return struct.pack(">HH", 0x8022, len(text)) + text + b"\x00" * pad

    body = b"".join([
        attr_mapped(0x0001, ip4, src_port),        # MAPPED-ADDRESS
        attr_mapped(0x0004, lip4, local_port),     # SOURCE-ADDRESS
        attr_mapped(0x0005, lip4, CHANGED_PORT),   # CHANGED-ADDRESS
        attr_xor_mapped(ip4, src_port),            # XOR-MAPPED-ADDRESS
        attr_software(SOFTWARE),
    ]) + echo_ntl_attrs(data)
    return struct.pack(">HH", 0x0101, len(body)) + hdr + body


# NTL rides on STUN with private attributes 0x9090 (16-bit fields + 16-byte
# player-id string identifying the transaction) and 0x9091 (message header /
# sequence).  The client's response parser 0x3BE558B DROPS any response that
# lacks 0x9090 (it uses it to find the pending transaction, 0x3BE514D), which
# made every quality/keep-alive request retransmit and the match-start network
# test never finish.  Echo them (and PADDING 0x26) back verbatim.
NTL_ECHO_ATTRS = (0x9090, 0x9091, 0x0026)


def echo_ntl_attrs(data):
    out = b""
    o = 20
    end = min(len(data), 20 + struct.unpack_from(">H", data, 2)[0]) if len(data) >= 20 else 0
    while o + 4 <= end:
        t, ln = struct.unpack_from(">HH", data, o)
        v = data[o + 4:o + 4 + ln]
        pad = (4 - ln % 4) % 4
        if t in NTL_ECHO_ATTRS:
            out += struct.pack(">HH", t, ln) + v + b"\x00" * pad
        o += 4 + ln + pad
    return out


# --------------------------------------------------------------------------
# KPS game-relay transport (static RE + Unicorn, OpenCode rounds 4-5,
# verified 2026-11-18 against the 36 real captured client datagrams).
#   wire  = feedback-RC4(frame): ct[i] = pt[i] ^ ks[i] ^ fb, fb0 = 0xEA
#           (0x4204934 / 0x4204AEA, fb0 from 042047EE), keystream restarts
#           at 0 for every datagram (0x4204A5A).
#   frame = byte0 (rand6 | 0x80 flag | 0x40 zlib) | htons(checksum) | payload
#           (0x420ACA2 / 0x420B13C).  checksum = ones-complement over
#           byte0(without 0x40) || payload.
#   KX    : client m1 payload = RC4(KX_KEY, htonl(xorshift32(tA*1000)))
#           wire key = KPS_OUTER_KEY (256 bytes written by 0x35762FC case 0)
#           relay m2 payload = RC4(KX_KEY, session_key)
#           session_key = fold4(nonce + xorshift32(tB*1000))   (0x420C08D)
#   Secure: same frame + cipher, key = 4-byte session key.
# --------------------------------------------------------------------------
KPS_FB0 = 0xEA
KPS_KX_KEY = bytes.fromhex("a977d392db0e55b99d1641c2d4f82739")       # 0x227BBB0
KPS_OUTER_KEY = bytes.fromhex(
    "f1c6b5b6b08b5603cd22a73064340a109feb869b39d6e5d2d2f9f8964af91eb8"
    "98c9b68c69a8e7ba7ccf435be0f72874f7064cc61b9eeea3ff8351dd8ea2d164"
    "c777bb431d154e07f53177d18ca337e2efc27c0b0017a62f41eaa0e6fcc1e2e5"
    "64cff1d812ebfbf346a01076b9d4a19fc19604075ac14d205332ff23f737ece9"
    "314bc3f3aa4547e61bd300ee07a6d4cefbd264bc375345cd089d3f6b3c5f2b7a"
    "726b2000a8f3f319b295c78cf67985c100488f26fb9813d8e4d30d3a346fb3c1"
    "759b4beb0ce62e617a38a6876d604ddacb0298670f559d152fd632826abb0981"
    "04237a42d78a16e667a5b403f62a4fc97da9f43069911692eed23a408556d6ce")
_M32 = 0xFFFFFFFF
_KS_CACHE = {}


def _rc4_stream(key, n):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 255
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for _ in range(n):
        i = (i + 1) & 255
        j = (j + S[i]) & 255
        S[i], S[j] = S[j], S[i]
        out.append(S[(S[i] + S[j]) & 255])
    return bytes(out)


def _keystream(key, n):
    ks = _KS_CACHE.get(key)
    if ks is None or len(ks) < n:
        ks = _rc4_stream(key, max(n, 2048))
        if len(_KS_CACHE) > 256:
            _KS_CACHE.clear()
        _KS_CACHE[key] = ks
    return ks


def _xorshift32(x):
    x &= _M32
    x ^= (x << 13) & _M32
    x ^= x >> 7
    x ^= (x << 5) & _M32
    return x


def kps_wire_encrypt(pt, key):
    ks = _keystream(key, len(pt))
    fb, out = KPS_FB0, bytearray()
    for i, b in enumerate(pt):
        fb = b ^ ks[i] ^ fb
        out.append(fb)
    return bytes(out)


def kps_wire_decrypt(ct, key):
    ks = _keystream(key, len(ct))
    fb, out = KPS_FB0, bytearray()
    for i, b in enumerate(ct):
        out.append(b ^ ks[i] ^ fb)
        fb = b
    return bytes(out)


def _kps_cksum(data):
    s = 0
    for i in range(0, len(data) - 1, 2):
        s += (data[i] << 8) | data[i + 1]
    if len(data) % 2:
        s += data[-1] << 8
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def kps_frame(flag, payload):
    b0 = (os.urandom(1)[0] & 0x3F) | (0x80 if flag else 0)
    body = struct.pack(">H", _kps_cksum(bytes([b0]) + payload)) + payload
    comp = zlib.compress(body, 9)
    if len(comp) <= len(body):
        return bytes([b0 | 0x40]) + comp
    return bytes([b0]) + body


def kps_parse(frame):
    """-> (flag, payload) or None if the checksum/zlib does not verify."""
    if len(frame) < 3:
        return None
    b0 = frame[0]
    if b0 & 0x40:
        try:
            body = zlib.decompress(frame[1:])
        except zlib.error:
            return None
        b0 &= ~0x40 & 0xFF
    else:
        body = frame[1:]
    if len(body) < 2:
        return None
    payload = body[2:]
    if _kps_cksum(bytes([b0]) + payload) != struct.unpack(">H", body[:2])[0]:
        return None
    return b0 & 0x80, payload


def kps_session_key(nonce, relay_clock):
    x = (nonce + _xorshift32((relay_clock * 1000) & _M32)) & _M32
    out = bytearray()
    for _ in range(4):
        x = _xorshift32(x)
        out.append(((((0x80808081 * x) >> 39) & 0xFF) + (x & 0xFF)) & 0xFF)
    return bytes(out)


def _kps_rc4(key, data):
    ks = _keystream(key, len(data))
    return bytes(a ^ b for a, b in zip(data, ks))


class KpsPeer:
    def __init__(self, addr):
        self.addr = addr
        self.nonce = None
        self.key = None
        self.m2 = None
        self.seen = time.time()


class KpsRelay:
    """Passive KPS endpoint per client + fan-out of decrypted payloads."""

    def __init__(self):
        self.peers = {}

    def _kx(self, addr, data):
        """Return (peer, reply) if data is a KX m1 under the outer key."""
        if len(data) != 7:
            return None
        p = kps_parse(kps_wire_decrypt(data, KPS_OUTER_KEY))
        if p is None or len(p[1]) != 4:
            return None
        nonce = struct.unpack(">I", _kps_rc4(KPS_KX_KEY, p[1]))[0]
        peer = self.peers.get(addr)
        if peer is None or peer.nonce != nonce:
            peer = KpsPeer(addr)
            peer.nonce = nonce
            clock = struct.unpack("<I", os.urandom(4))[0]
            peer.key = kps_session_key(nonce, clock)
            peer.m2 = kps_wire_encrypt(
                kps_frame(1, _kps_rc4(KPS_KX_KEY, peer.key)), KPS_OUTER_KEY)
            self.peers[addr] = peer
            log("RELAY", "KPS KX from %s:%d nonce=%08X session-key=%s"
                % (addr[0], addr[1], nonce, peer.key.hex()))
        return peer, peer.m2

    def handle(self, addr, data):
        """-> list of (dest_addr, datagram)."""
        now = time.time()
        for a in [a for a, p in self.peers.items() if now - p.seen > 120]:
            del self.peers[a]
        peer = self.peers.get(addr)
        if peer is not None:
            p = kps_parse(kps_wire_decrypt(data, peer.key))
            if p is not None:
                peer.seen = now
                flag, payload = p
                log("RELAY", "KPS %s:%d -> payload %dB flag=%d: %s"
                    % (addr[0], addr[1], len(payload), 1 if flag else 0,
                       RelayProbe._hex(payload)))
                out = []
                for a, q in self.peers.items():
                    if a != addr:
                        out.append((a, kps_wire_encrypt(kps_frame(flag, payload), q.key)))
                return out
        kx = self._kx(addr, data)            # first m1, or a resend of it
        if kx is not None:
            kx[0].seen = now
            return [(addr, kx[1])]
        log("RELAY", "KPS %s:%d %dB not decodable (no session / bad checksum)"
            % (addr[0], addr[1], len(data)))
        return []


class RelayProbe(threading.Thread):
    """Logs whatever a client sends to the 'game relay' (CMD_GET_GAMERELAY
    points here).  The relay protocol is unknown, so this never replies; it
    only records the first bytes in hex (always, even with verbose = 0)."""

    def __init__(self, port, proto, mode="log"):
        super().__init__(daemon=True)
        self.port, self.proto = port, proto
        # mode (lan.ini relay_mode): "log" = never reply (old behaviour);
        # "echo" = EXPERIMENT 2026-11-17: send every datagram straight back to
        # its sender from this same socket (static RE: the client drops
        # replies whose source ip:port is not its relay), and forward every
        # datagram that is not a 7-byte probe to all other recent senders.
        self.mode = mode
        # "kps" (default since 2026-11-18) = real KPS passive endpoint: key
        # exchange with each client, decrypt, re-encrypt for every other one.
        self.peers = {}          # (ip, port) -> last seen time
        self.kps = KpsRelay()

    @staticmethod
    def _hex(data):
        return " ".join("%02X" % b for b in data[:256]) + (
            " ..." if len(data) > 256 else "")

    def run(self):
        try:
            if self.proto == "UDP":
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.bind(("0.0.0.0", self.port))
                log("RELAY", "probe listening UDP :%d" % self.port)
                log("RELAY", "UDP mode: %s" % self.mode)
                while True:
                    data, addr = s.recvfrom(65536)
                    log("RELAY", "UDP %s:%d %dB: %s"
                        % (addr[0], addr[1], len(data), self._hex(data)))
                    try:
                        if self.mode == "kps":
                            for dest, out in self.kps.handle(addr, data):
                                s.sendto(out, dest)
                                log("RELAY", "UDP -> %s:%d %dB: %s"
                                    % (dest[0], dest[1], len(out), self._hex(out)))
                        elif self.mode == "echo":
                            self._echo(s, data, addr)
                    except Exception as e:
                        log("RELAY", "%s error: %s" % (self.mode, e))
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", self.port))
            s.listen(8)
            log("RELAY", "probe listening TCP :%d" % self.port)
            while True:
                c, addr = s.accept()
                threading.Thread(target=self._tcp, args=(c, addr), daemon=True).start()
        except Exception as e:
            log("RELAY", "probe %s :%d failed: %s" % (self.proto, self.port, e))

    def _echo(self, s, data, addr):
        now = time.time()
        self.peers[addr] = now
        for a in [a for a, t in self.peers.items() if now - t > 60]:
            del self.peers[a]
        if len(data) == 7:
            s.sendto(data, addr)
            log("RELAY", "UDP -> %s:%d echo %s" % (addr[0], addr[1], self._hex(data)))
            return
        for a in self.peers:
            if a != addr:
                s.sendto(data, a)
                log("RELAY", "UDP %s:%d -> %s:%d fwd %dB"
                    % (addr[0], addr[1], a[0], a[1], len(data)))

    def _tcp(self, c, addr):
        log("RELAY", "TCP connect from %s:%d" % addr)
        c.settimeout(30)
        try:
            while True:
                data = c.recv(65536)
                if not data:
                    break
                log("RELAY", "TCP %s:%d %dB: %s"
                    % (addr[0], addr[1], len(data), self._hex(data)))
        except Exception as e:
            log("RELAY", "TCP %s:%d closed (%s)" % (addr[0], addr[1], e))
        finally:
            c.close()


class STUN(threading.Thread):
    def __init__(self, port):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", port))
        self.sock.settimeout(0.5)
        self.port = port
        self.alive = True
        self.local_ip = "0.0.0.0"

    def run(self):
        log("STUN", "listening on :%d" % self.port)
        while self.alive:
            try:
                data, addr = self.sock.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            # answer first: the game times this round trip (link quality)
            try:
                reply = stun_reply(data, addr[0], addr[1], self.local_ip, self.port)
            except Exception as e:
                log("STUN", "reply error: %r" % e)
                continue
            if reply:
                self.sock.sendto(reply, addr)
            log("STUN", "%s:%d recv %dB:\n%s" % (addr[0], addr[1], len(data), hexdump(data)))
            save_capture("stun", "%s_%d_%s" % (addr[0], addr[1], time.strftime("%H%M%S")), data)
            if reply:
                log("STUN", "-> %s:%d binding response %dB (mapped %s:%d)"
                    % (addr[0], addr[1], len(reply), addr[0], addr[1]))
            else:
                log("STUN", "-> ignored (not a binding request)")


# ==========================================================================
# misc
# ==========================================================================

def read_ini(path):
    """Tiny INI reader (section-less keys, ';' comments)."""
    out = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.split(";", 1)[0].strip()
                if not line or line.startswith("[") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                out[k.strip().lower()] = v.strip()
    except Exception:
        pass
    return out


def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"


# CMD_SET_CURRENTPLAYER reply: of its 20 quality fields the PC client only
# uses TWO (verified statically):
#   completion handler 0x35105a9 copies green_ping ([cmd+0x200]) and
#   yellow_ping ([cmd+0x20c]) to [[0x26158f0]+8]+0xb0 / +0xb4; nothing else.
#   0x345f150(rtt): rtt < green_ping -> 3 (green), < yellow_ping -> 2
#   (yellow), else 1 (red); unsigned compare, so 0/omitted = ALWAYS red.
#   Caller 0x3468aec rates the room-member ping measured by 0x356a118
#   (30000 = timeout, clock in ms).
# The other 18 fields (band/loss/delay/p2ptimeout/delay_frame_*/...) are
# parsed but never read by this client, so they are not sent.
NETPLAY_DEFAULTS = {"green_ping": 100, "yellow_ping": 200}


def _disable_quickedit():
    """Windows: clicking in the console enters QuickEdit selection, which
    blocks every print() -- and so every server thread -- until a key is
    pressed.  Turn QuickEdit off for this console."""
    if os.name != "nt":
        return
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-10)                 # STD_INPUT_HANDLE
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            # clear ENABLE_QUICK_EDIT_MODE (0x40), keep EXTENDED_FLAGS (0x80)
            k.SetConsoleMode(h, (mode.value & ~0x40) | 0x80)
    except Exception:
        pass


def main():
    _disable_quickedit()
    ap = argparse.ArgumentParser(description="PES17 local Konami endpoint emulator")
    ap.add_argument("--http", type=int, default=None)
    ap.add_argument("--gate", type=int, default=None)
    ap.add_argument("--account", type=int, default=None)
    ap.add_argument("--menu", type=int, default=None)
    ap.add_argument("--stun", type=int, default=None)
    ap.add_argument("--pairing", type=int, default=None,
                    help="1 = hand the first two queued players to each other")
    ap.add_argument("--advertise", default=None,
                    help="IP to advertise in server lists (default: lan.ini or detected LAN IP)")
    ap.add_argument("--self-test", action="store_true",
                    help="decode the reference capture and exit")
    args = ap.parse_args()

    if args.self_test:
        import runpy
        runpy.run_module("ncl_proto", run_name="__main__")
        return

    ini = read_ini(os.path.join(BASE, "lan.ini"))

    def pick_i(key, default):
        try:
            return int(ini.get(key, default))
        except (TypeError, ValueError):
            return default

    args.http = args.http if args.http is not None else pick_i("port", 8080)
    args.gate = args.gate if args.gate is not None else pick_i("gate_port", 10000)
    args.account = args.account if args.account is not None else pick_i("account_port", 10001)
    args.menu = args.menu if args.menu is not None else pick_i("menu_port", 10002)
    args.stun = args.stun if args.stun is not None else pick_i("stun_port", 3478)

    ini_host = (ini.get("host") or "").strip()
    if args.advertise:
        ip = args.advertise
    elif ini_host and ini_host != "127.0.0.1":
        ip = ini_host
    else:
        ip = lan_ip()

    ports = {"GATE": args.gate, "ACCOUNT": args.account, "MENU": args.menu}
    cfg = ServerConfig(ip, ports)
    cfg.force_advertise = bool(args.advertise)
    cfg.http_port = args.http
    cfg.load_players()
    cfg.result_ok = pick_i("result_ok", 0)
    cfg.result_str = (ini.get("result_str") or "").strip()
    cfg.svrgid = pick_i("svrgid", 1)
    cfg.reply_seq_mode = (ini.get("reply_seq_mode") or "echo").strip().lower()
    cfg.reply_rqid_mode = (ini.get("reply_rqid_mode") or "echo").strip().lower()
    cfg.reply_delay_ms = pick_i("reply_delay_ms", 0)
    cfg.close_after_reply = pick_i("close_after_reply", 0)
    cfg.svrlist_empty = pick_i("svrlist_empty", 0)
    cfg.pairing = args.pairing if args.pairing is not None else pick_i("pairing", 0)
    cfg.netsci = pick_i("netsci", 0)
    cfg.auto_player = pick_i("auto_player", 1)
    cfg.player_name = (ini.get("player_name") or "").strip()
    global VERBOSE
    VERBOSE = pick_i("verbose", 0)
    cfg.netplay_params = pick_i("netplay_params", 1)
    cfg.relay_port = pick_i("relay_port", 10010)
    cfg.relay_mode = (ini.get("relay_mode") or "kps").strip().lower()
    cfg.netplay = {}
    for k, v in NETPLAY_DEFAULTS.items():
        cfg.netplay[k] = pick_i("np_" + k, v)
    log("MAIN", "netplay params %s: %r" % ("ON" if cfg.netplay_params else "OFF", cfg.netplay))
    load_proto_opt_overrides()
    _types = (ini.get("svrlist_types") or "").strip()
    if _types:
        cfg.svrlist_type_list = [t.strip().upper() for t in _types.split(",")
                                 if t.strip()]
    log("MAIN", "lan.ini: host=%r result_ok=%d result_str=%r svrgid=%d pairing=%d"
        % (ini_host or "(auto)", cfg.result_ok, cfg.result_str, cfg.svrgid, cfg.pairing))
    log("MAIN", "svrlist_types: %r" % (cfg.svrlist_type_list,))
    log("MAIN", "test knobs: seq=%s rqid=%s delay=%dms close=%d empty_list=%d"
        % (cfg.reply_seq_mode, cfg.reply_rqid_mode, cfg.reply_delay_ms,
           cfg.close_after_reply, cfg.svrlist_empty))

    log("MAIN", "=== pes17_gate_server starting (build 2026-11-18-mom4-kps) ===")
    log("MAIN", "advertised LAN IP: %s" % ip)
    log("MAIN", "gate :%d  account :%d  menu :%d  stun :%d  http :%d"
        % (args.gate, args.account, args.menu, args.stun, args.http))

    os.makedirs(CAPDIR, exist_ok=True)

    srv = HTTPServer(args.http, ip)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log("HTTP", "listening on :%d" % args.http)

    listeners = []
    for label, port in (("GATE", args.gate), ("ACCOUNT", args.account), ("MENU", args.menu)):
        t = NclTCP(cfg, port, label)
        t.start()
        listeners.append(t)

    stun = STUN(args.stun)
    stun.local_ip = ip
    stun.start()

    udp = NclUDP(cfg, args.gate)
    udp.start()

    RelayProbe(cfg.relay_port, "TCP").start()
    if cfg.relay_mode == "external":
        # 2026-11-24: the game relay is the separate kps_relay.py (research_notes/work/relay_re9)
        # listening on udp/relay_port; do not bind that port here.
        log("RELAY", "relay_mode=external: UDP :%d left to kps_relay.py" % cfg.relay_port)
    else:
        RelayProbe(cfg.relay_port, "UDP", cfg.relay_mode).start()

    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        log("MAIN", "shutting down")
        for t in listeners:
            t.alive = False
        stun.alive = False
        udp.alive = False
        srv.shutdown()


if __name__ == "__main__":
    main()
