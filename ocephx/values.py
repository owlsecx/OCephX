from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .configuration import CONFIG

def norm_key(k: str) -> str:
    """Ceph treats spaces, dashes and underscores in option names as equivalent."""
    k = k.strip().strip('"').strip()
    if k.lower().startswith("mgr/"):
        return k.lower()
    return re.sub(r"[\s\-]+", "_", k.lower())


def unquote(v: str) -> str:
    v = (v or "").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def tb(v: Any) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    s = str(v if v is not None else "").strip().lower()
    if s in ("true", "yes", "1", "on", "y", "enabled"):
        return True
    if s in ("false", "no", "0", "off", "n", "disabled"):
        return False
    return None


def to_int(v: Any, default: Optional[int] = None) -> Optional[int]:
    try:
        return int(float(str(v).strip().split()[0]))
    except (ValueError, IndexError, TypeError):
        return default


def to_float(v: Any, default: Optional[float] = None) -> Optional[float]:
    try:
        return float(str(v).strip().split()[0])
    except (ValueError, IndexError, TypeError):
        return default


def debug_level(v: Any) -> int:
    """'20/20', '1/5' or '10' → the in-memory/log level (first component)."""
    parts = re.split(r"[/\s]", str(v or "").strip())
    lv = [to_int(p, 0) or 0 for p in parts if p]
    return lv[0] if lv else 0


def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]


def is_reference(v: Any) -> bool:
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{|\{\{|env\(|file\(|@|vault:|<|/)", s)) or s.lower() in ("", "none", "null")


def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
        return "wildcard"
    if h.lower() == "localhost":
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"


def split_host_port(s: str) -> Tuple[str, Optional[int]]:
    s = s.strip()
    m = re.match(r"^\[([0-9a-fA-F:.]+)\](?::(\d+))?$", s)
    if m:
        return m.group(1), (int(m.group(2)) if m.group(2) else None)
    if s.count(":") == 1:
        h, p = s.split(":")
        return h, to_int(p)
    return s, None


def parse_mon_host(v: str) -> List[List[Tuple[str, str, Optional[int]]]]:
    """mon_host → list of monitors, each a list of (proto, host, port)."""
    mons: List[List[Tuple[str, str, Optional[int]]]] = []
    depth, cur = 0, ""
    items: List[str] = []
    for ch in str(v or ""):
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch in ",; " and depth == 0:
            if cur.strip():
                items.append(cur.strip())
            cur = ""
            continue
        cur += ch
    if cur.strip():
        items.append(cur.strip())
    for it in items:
        addrs: List[Tuple[str, str, Optional[int]]] = []
        inner = it[1:-1] if it.startswith("[") and it.endswith("]") and ("v1:" in it or "v2:" in it) else it
        for a in inner.split(","):
            a = a.strip()
            if not a:
                continue
            proto = ""
            m = re.match(r"^(v1|v2|any):(.*)$", a)
            if m:
                proto, a = m.group(1), m.group(2)
            a = a.split("/")[0]
            h, p = split_host_port(a)
            if not proto:
                proto = "v1" if p == 6789 else ("v2" if p == 3300 else "auto")
            addrs.append((proto, h, p))
        if addrs:
            mons.append(addrs)
    return mons


def cephx_key_ok(k: str) -> bool:
    try:
        raw = base64.b64decode(k.strip(), validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(raw) == 28 and raw[0] == 1


def parse_frontends(v: str) -> List[Dict[str, Any]]:
    """rgw_frontends = 'beast port=80 ssl_port=443 ...' (several frontends separated by ',')."""
    out: List[Dict[str, Any]] = []
    for part in re.split(r",(?=\s*(?:beast|civetweb|asio)\b)", unquote(v)):
        toks = part.split()
        if not toks:
            continue
        fe: Dict[str, Any] = {"type": toks[0].lower(), "opts": {}, "plain": [], "tls": []}
        for t in toks[1:]:
            if "=" in t:
                k, val = t.split("=", 1)
                fe["opts"].setdefault(k.lower(), []).append(val)
        o = fe["opts"]
        if fe["type"] == "civetweb":
            for pv in o.get("port", []):
                for p in pv.split("+"):
                    h, port = (p.rsplit(":", 1) if ":" in p else ("0.0.0.0", p))
                    (fe["tls"] if port.endswith("s") else fe["plain"]).append(h or "0.0.0.0")
            if not o.get("port"):
                fe["plain"].append("0.0.0.0")
        else:
            for _p in o.get("port", []):
                fe["plain"].append("0.0.0.0")
            for e in o.get("endpoint", []):
                fe["plain"].append(split_host_port(e)[0])
            for _p in o.get("ssl_port", []):
                fe["tls"].append("0.0.0.0")
            for e in o.get("ssl_endpoint", []):
                fe["tls"].append(split_host_port(e)[0])
            if not fe["plain"] and not fe["tls"]:
                fe["plain"].append("0.0.0.0")   # beast default port=7480
        out.append(fe)
    return out


class Entry:
    __slots__ = ("section", "key", "value", "file", "line", "src")

    def __init__(self, section: str, key: str, value: str, file: str, line: int, src: str) -> None:
        self.section, self.key, self.value = section, key, value
        self.file, self.line, self.src = file, line, src


class Entity:
    def __init__(self, name: str, file: str, line: int, src: str) -> None:
        self.name, self.file, self.line, self.src = name, file, line, src
        self.key: str = ""
        self.caps: Dict[str, str] = {}


def _strip_inline_comment(v: str) -> str:
    q = ""
    for i, ch in enumerate(v):
        if ch in "\"'":
            if not q:
                q = ch
            elif q == ch:
                q = ""
        elif ch in "#;" and not q and (i == 0 or v[i - 1].isspace()):
            return v[:i].rstrip()
    return v.strip()


def parse_ini(text: str) -> Tuple[List[Tuple[str, str, str, int]], List[Tuple[str, int]]]:
    """Ceph INI dialect → [(section, raw_key, value, line)], warnings."""
    out: List[Tuple[str, str, str, int]] = []
    warns: List[Tuple[str, int]] = []
    section = "global"
    pending = ""
    pending_ln = 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        ln = i
        if pending:
            line = pending + line.strip()
            ln = pending_ln
            pending = ""
        s = line.strip()
        if not s or s[0] in "#;":
            continue
        if s.endswith("\\"):
            pending, pending_ln = s[:-1], ln
            continue
        m = re.match(r"^\[\s*([^\]]+?)\s*\]\s*([#;].*)?$", s)
        if m:
            section = m.group(1).strip().lower()
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            out.append((section, k.strip(), unquote(_strip_inline_comment(v)), ln))
        elif re.match(r"^\s*(key|caps\s+\w+)\s*:", s):
            k, v = s.split(":", 1)
            out.append((section, k.strip(), unquote(_strip_inline_comment(v)), ln))
        else:
            warns.append((s[:60], ln))
    return out, warns


def parse_auth_ls(text: str, disp: str) -> List[Entity]:
    """`ceph auth ls` style: entity line, then indented key: / caps: [svc] ..."""
    ents: List[Entity] = []
    cur: Optional[Entity] = None
    for i, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.strip().startswith(("installed auth", "#")):
            continue
        if not raw[0].isspace() and re.match(r"^[a-z][\w.\-]*\.[\w.\-]+\s*$", raw.strip()):
            cur = Entity(raw.strip(), disp, i, "auth")
            ents.append(cur)
            continue
        if cur is None:
            continue
        s = raw.strip()
        m = re.match(r"^key:\s*(\S+)", s)
        if m:
            cur.key = m.group(1)
            continue
        m = re.match(r"^caps:\s*\[(\w+)\]\s*(.*)$", s)
        if m:
            cur.caps[m.group(1).lower()] = unquote(m.group(2))
    return ents


def entities_from_ini(rows: List[Tuple[str, str, str, int]], disp: str, src: str) -> List[Entity]:
    by: Dict[str, Entity] = {}
    for sec, k, v, ln in rows:
        nk = norm_key(k)
        if nk == "key" or nk.startswith("caps_"):
            e = by.get(sec)
            if e is None:
                e = by[sec] = Entity(sec, disp, ln, src)
            if nk == "key":
                e.key = v
            else:
                e.caps[nk[5:]] = v
    return list(by.values())


_DUMP_HDR_RE = re.compile(r"^\s*WHO\s+MASK\s+LEVEL\s+OPTION\s+VALUE", re.I)


_LEVELS = ("basic", "advanced", "dev")


def parse_dump_text(text: str) -> List[Tuple[str, str, str, int]]:
    """`ceph config dump` table: WHO MASK LEVEL OPTION VALUE RO (MASK may be empty)."""
    rows: List[Tuple[str, str, str, int]] = []
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.rstrip()
        if not s.strip() or _DUMP_HDR_RE.match(s) or s.lstrip().startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 3:
            continue
        who, rest = parts[0], parts[1:]
        if rest[0] in _LEVELS:
            rest = rest[1:]
        elif len(rest) >= 2 and rest[1] in _LEVELS:
            rest = rest[2:]
        if not rest:
            continue
        opt = rest[0]
        vals = rest[1:]
        if vals and vals[-1] == "*":
            vals = vals[:-1]
        rows.append((who.lower(), opt, unquote(" ".join(vals)), i))
    return rows


def parse_dump_json(data: Any) -> List[Tuple[str, str, str, int]]:
    rows: List[Tuple[str, str, str, int]] = []
    if isinstance(data, list):
        for d in data:
            if isinstance(d, dict) and "name" in d:
                rows.append((str(d.get("section", "global")).lower(), str(d["name"]),
                             str(d.get("value", "")), 0))
    return rows


def parse_configkey(data: Dict[str, Any]) -> List[Tuple[str, str, str, int]]:
    """`ceph config-key dump` → rows. config/<who>/<opt> keys map onto the config database."""
    rows: List[Tuple[str, str, str, int]] = []
    for k, v in data.items():
        k2 = str(k)
        val = v if isinstance(v, str) else json.dumps(v)
        if k2.startswith("config/"):
            parts = k2.split("/")
            if len(parts) >= 3:
                rows.append((parts[1].lower(), "/".join(parts[2:]), val, 0))
                continue
        if k2.startswith("config-history/"):
            continue
        rows.append(("mgr" if k2.startswith("mgr/") else "global", k2, val, 0))
    return rows


_POOL_RE = re.compile(r"^pool\s+(\d+)\s+'([^']+)'\s+(replicated|erasure)\s+(.*)$")


def _kw(rest: str, k: str) -> str:
    m = re.search(r"\b" + k + r"\s+(\S+)", rest)
    return m.group(1) if m else ""


def parse_pools_text(text: str, disp: str) -> Tuple[List[Dict[str, Any]], Set[str], str]:
    pools: List[Dict[str, Any]] = []
    flags: Set[str] = set()
    release = ""
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        m = _POOL_RE.match(s)
        if m:
            rest = m.group(4)
            pools.append({"name": m.group(2), "type": m.group(3), "size": to_int(_kw(rest, "size"), 0) or 0,
                          "min_size": to_int(_kw(rest, "min_size"), 0) or 0, "flags": _kw(rest, "flags").split(","),
                          "application": _kw(rest, "application"), "profile": _kw(rest, "profile"),
                          "file": disp, "line": i})
            continue
        m = re.match(r"^flags\s+(\S+)", s)
        if m:
            flags.update(m.group(1).split(","))
        m = re.match(r"^require_osd_release\s+(\S+)", s)
        if m:
            release = m.group(1)
    return pools, flags, release


def parse_osd_dump_json(data: Dict[str, Any], disp: str) -> Tuple[List[Dict[str, Any]], Set[str], str]:
    pools: List[Dict[str, Any]] = []
    for p in data.get("pools", []) or []:
        if not isinstance(p, dict):
            continue
        t = p.get("type")
        pools.append({"name": str(p.get("pool_name", p.get("pool", "?"))),
                      "type": "erasure" if t in (3, "erasure") else "replicated",
                      "size": to_int(p.get("size"), 0) or 0, "min_size": to_int(p.get("min_size"), 0) or 0,
                      "flags": str(p.get("flags_names", "")).split(","),
                      "application": ",".join((p.get("application_metadata") or {}).keys()),
                      "profile": str(p.get("erasure_code_profile", "")), "file": disp, "line": 0})
    flags = set(str(data.get("flags", "")).split(",")) - {""}
    return pools, flags, str(data.get("require_osd_release", ""))


def walk_json(node: Any):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from walk_json(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk_json(v)


def parse_bucket_acl(data: Any, disp: str) -> List[Dict[str, Any]]:
    """S3 get-bucket-acl JSON or `radosgw-admin policy` JSON → public (group) grants."""
    out: List[Dict[str, Any]] = []
    bucket = ""
    if isinstance(data, dict):
        bucket = str(data.get("Bucket") or data.get("bucket") or data.get("bucket_name") or "")
    for d in walk_json(data):
        g = None
        for k in ("Grantee", "grantee", "grant"):
            if isinstance(d.get(k), dict):
                g = d[k]
        if g is None:
            continue
        blob = json.dumps(g)
        if "AllUsers" not in blob and "AuthenticatedUsers" not in blob:
            continue
        perm: Any = d.get("Permission") or d.get("permission") or g.get("permission") or ""
        if isinstance(perm, dict):
            fl = to_int(perm.get("flags"), 0) or 0
            perm = "FULL_CONTROL" if fl == 15 else ("WRITE" if fl & 2 else "READ")
        out.append({"bucket": bucket or Path(disp).stem,
                    "group": "AllUsers" if "AllUsers" in blob else "AuthenticatedUsers",
                    "perm": str(perm or "READ").upper(), "file": disp})
    return out


def parse_fstab(text: str, disp: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) >= 4 and parts[2] in ("ceph", "fuse.ceph", "ceph-fuse"):
            opts: Dict[str, str] = {}
            for o in parts[3].split(","):
                k, _, v = o.partition("=")
                opts[k] = v
            out.append({"source": parts[0], "mount": parts[1], "type": parts[2], "opts": opts,
                        "file": disp, "line": i})
    return out


def sniff(text: str, name: str) -> Tuple[str, Any]:
    """Classify a file by its content. Returns (kind, parsed-json-or-None)."""
    low = name.lower()
    st = text.lstrip()
    if low == "fstab" or low.endswith(".fstab"):
        return "fstab", None
    if st[:1] in "[{" and (low.endswith(".json") or st[:1] == "{" or st.startswith("[{") or st.startswith("[\n")):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if data is not None:
            if isinstance(data, list) and data and isinstance(data[0], dict) and "name" in data[0] \
                    and "value" in data[0]:
                return "dump_json", data
            if isinstance(data, dict):
                if isinstance(data.get("pools"), list):
                    return "osd_json", data
                if "auth_dump" in data:
                    return "auth_json", data
                if any(str(k).startswith(("mgr/", "config/", "config-history/")) for k in data):
                    return "configkey", data
            if isinstance(data, list) and data and isinstance(data[0], dict) and "entity" in data[0]:
                return "auth_json", data
            blob = json.dumps(data)[:200000]
            if "AllUsers" in blob or "AuthenticatedUsers" in blob or "Grants" in blob or "grant_map" in blob:
                return "acl", data
            return "", None
    if any(_DUMP_HDR_RE.match(ln) for ln in text.splitlines()[:5]):
        return "dump_text", None
    if re.search(r"(?m)^pool\s+\d+\s+'[^']+'\s+(replicated|erasure)", text):
        return "pools", None
    if re.search(r"(?m)^[a-z][\w.\-]*\.[\w.\-]+\s*\n\s+key:\s*\S+", text):
        return "auth_ls", None
    if re.search(r"(?mi)^\s*key\s*=\s*\S+", text) and re.search(r"(?m)^\s*\[[a-z]+\.[^\]]*\]", text) and \
            not re.search(r"(?mi)^\s*(mon[ _]host|fsid|auth[ _]\w+[ _]required)\s*=", text):
        return "keyring", None
    if re.search(r"(?mi)^\s*\[(global|mon|osd|mds|mgr|client[\w.\-]*)\]", text) or \
            re.search(r"(?mi)^\s*(fsid|mon[ _]host|auth[ _]\w+[ _]required|ms[ _]\w+[ _]mode)\s*=", text):
        return "conf", None
    return "", None
