#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pes17_schema.py -- response field types for every ncl command, recovered
statically from PES2017.exe (see re_tools/schema.py, 2026-11-11).

Why this exists
---------------
The client's generated Result parsers (commandautomake::Cmd*Result, vtable
slot 2) read each msgpack field with a fixed C++ type:

  * int    : accepted only when the msgpack type is POSITIVE_INTEGER (2) or
             NEGATIVE_INTEGER (3); anything else silently becomes 0.
  * string : std::string(ptr = via+4, len = via+0) -- NO type check.  A
             non-zero integer in a string field therefore becomes
             (len = N, ptr = 0) and the client reads N bytes from address 0:
             instant crash.  Integer 0 happens to give an empty string.
  * array  : each element must be a msgpack str/bin *blob* whose bytes are a
             second msgpack document (decoded with msgpack_unpack again).

So every reply must match these types.  `coerce()` fixes a reply dict in
place before it is packed: ints <-> strings are converted per the schema and
nested dicts inside lists are packed into blobs.

`result` is special: CommandObjectMio (0x3559127) treats an EMPTY result as
"reply not arrived yet" (it keeps waiting until the socket drops ->
ERR_CLIENT_SVRDISCONNECT) and compares a non-empty one with the global
"NOERR" (0x2617618, initialised at 0x461BA5A).  Success == "NOERR".
"""

import json
import os

import ncl_proto

BASE = os.path.dirname(os.path.abspath(__file__))
SUCCESS = "NOERR"

_SCHEMA = None


def schema():
    global _SCHEMA
    if _SCHEMA is None:
        try:
            with open(os.path.join(BASE, "pes17_schema.json"), encoding="utf-8") as f:
                _SCHEMA = json.load(f)
        except Exception:
            _SCHEMA = {}
    return _SCHEMA


def _key(msgid):
    # CMD_GET_SVRLIST -> cmdgetsvrlist (== lower-cased class name CmdGetSvrlist)
    return (msgid or "").replace("_", "").lower()


def entry(msgid):
    return schema().get(_key(msgid))


def field_types(msgid):
    """name -> type for every result field (top level and nested structs).

    Types: 'int', 'string', 'array<blob>', 'bool', 'float', '?'.  When a name
    appears twice with different types (nested structs) the first wins.
    """
    e = entry(msgid)
    out = {}
    if e:
        for name, typ in e["result"]:
            # HTTP/JSON parsers list a field twice: once for the "exists?"
            # check ('?') and once for the typed read.  Prefer a real type.
            if out.get(name, "?") == "?":
                out[name] = typ
    out["msgid"] = "string"
    out["rqid"] = "int"
    out["result"] = "string"
    return out


def _to_int(v):
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        return int(v)
    if isinstance(v, (bytes, bytearray)):
        v = v.decode("utf-8", "replace")
    if isinstance(v, str):
        try:
            return int(v.strip() or "0", 0)
        except ValueError:
            return 0
    return 0


def _to_str(v):
    if isinstance(v, str):
        return v
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).decode("utf-8", "replace")
    if isinstance(v, bool):
        return "1" if v else "0"
    if v is None:
        return ""
    return str(v)


class Raw(bytes):
    """A blob received from a client, forwarded byte-for-byte (never coerced)."""


def raw_blob(v):
    """str/bytes field holding a nested msgpack document -> Raw bytes."""
    if isinstance(v, str):
        v = v.encode("utf-8", "surrogateescape")
    return Raw(bytes(v)) if isinstance(v, (bytes, bytearray)) and v else None


def _coerce_dict(d, types, problems, path):
    for k in list(d.keys()):
        v = d[k]
        if isinstance(v, Raw):
            continue
        t = types.get(k)
        p = "%s.%s" % (path, k) if path else k
        if t == "blob":
            # ONE blob holding a msgpack map (e.g. CmdGetPlayerlist
            # player_data, parser 0x4018704 decodes [obj+0x18]/[obj+0x1c]
            # directly).  Sending a list here crashed the client at 0x4018B65.
            if isinstance(v, (list, tuple)):
                problems.append("%s: list sent where ONE blob is expected -> "
                                "first element" % p)
                if not v:
                    del d[k]
                    continue
                v = v[0]
            if isinstance(v, Raw):
                d[k] = v
            elif isinstance(v, (dict, bytes, bytearray)):
                d[k] = _coerce_item(v, types, problems, p)
            else:
                problems.append("%s: %r where a blob is expected -> dropped" % (p, v))
                del d[k]
            continue
        if isinstance(v, (list, tuple)):
            d[k] = [_coerce_item(x, types, problems, "%s[%d]" % (p, i))
                    for i, x in enumerate(v)]
            if t not in (None, "array<blob>", "?"):
                problems.append("%s: list sent but parser expects %s" % (p, t))
            continue
        if t == "array<blob>":
            # A scalar where the parser expects an array is read as
            # (size = value, ptr = 0) -> crash.  Send an empty list instead.
            d[k] = []
            problems.append("%s: %r where an array is expected -> []" % (p, v))
        elif t == "int":
            if not isinstance(v, int) or isinstance(v, bool):
                d[k] = _to_int(v)
                problems.append("%s: %r -> int %r" % (p, v, d[k]))
        elif t == "string":
            if not isinstance(v, str):
                d[k] = _to_str(v)
                problems.append("%s: %r -> str %r" % (p, v, d[k]))
        elif t is None:
            problems.append("%s: field not read by client parser" % p)


def _coerce_item(x, types, problems, path):
    """List elements must be blobs holding a msgpack document."""
    if isinstance(x, Raw):
        return bytes(x)
    if isinstance(x, (bytes, bytearray)):
        try:
            obj, _ = ncl_proto.unpackb(bytes(x))
        except Exception:
            return bytes(x)
        if isinstance(obj, dict):
            _coerce_dict(obj, types, problems, path)
            return ncl_proto.packb(obj)
        return bytes(x)
    if isinstance(x, dict):
        _coerce_dict(x, types, problems, path)
        return ncl_proto.packb(x)
    return ncl_proto.packb(x)


def coerce(resp):
    """Fix types of a response dict in place.  Returns a list of notes."""
    problems = []
    if not isinstance(resp, dict):
        return problems
    types = field_types(resp.get("msgid"))
    if entry(resp.get("msgid")) is None:
        problems.append("no schema for %r (types left as-is)" % resp.get("msgid"))
    _coerce_dict(resp, types, problems, "")
    return problems


def http_defaults(msgid):
    """Default values for every scalar field of an HTTP (JSON) command reply.

    The JSON Result parsers read some fields without checking they exist,
    e.g. CmdGetAvatarHttpResult (0x3EA23F4) does asString("avatar_data") and
    strlen()s it -- a missing key gives a NULL char* (crash, 2026-11-12).
    So every int/string field the parser knows gets 0 / "".
    """
    out = {}
    for name, typ in field_types(msgid).items():
        if name in ("msgid", "rqid", "result"):
            continue
        if typ == "int":
            out[name] = 0
        elif typ == "string":
            out[name] = ""
    return out


def describe(msgid):
    e = entry(msgid)
    if not e:
        return "%s: unknown" % msgid
    return "%s (%s, parser @%s)\n  request: %s\n  result : %s" % (
        msgid, e["class"], e["parser"], ", ".join(e["request"]),
        ", ".join("%s:%s" % (n, t) for n, t in e["result"]))


if __name__ == "__main__":
    import sys
    for m in sys.argv[1:] or ["CMD_GET_SVRLIST", "CMD_GET_SERVER_ENV"]:
        print(describe(m))
