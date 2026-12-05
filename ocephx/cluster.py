from __future__ import annotations

import difflib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .configuration import CONFIG
from .knowledge import SECURITY_OPTIONS, _DAEMON_ENTITY_RE, _DEPRECATED_OPTIONS, _EXEMPT_CAP_ENTITIES, _MAINT_FLAGS, _OLD_RELEASES, _SECRET_EXEMPT_RE, _SECRET_NAME_RE, _WEAK_PASSWORDS
from .paths import Ctx, is_group_readable, is_world_readable, is_world_writable, mode_str
from .rules import finding
from .values import Entity, Entry, cephx_key_ok, debug_level, entities_from_ini, host_scope, is_reference, mask_secret, norm_key, parse_auth_ls, parse_bucket_acl, parse_configkey, parse_dump_json, parse_dump_text, parse_frontends, parse_fstab, parse_ini, parse_mon_host, parse_osd_dump_json, parse_pools_text, sniff, split_host_port, tb, to_float, to_int, walk_json

def _section_rank(sec: str) -> int:
    sec = sec.split("/")[0]
    return 0 if sec in ("global", "") else len(sec.split("."))


def _section_matches(sec: str, who: str) -> bool:
    sec = sec.split("/")[0]
    if sec in ("global", ""):
        return True
    if who == "global":
        return False
    return who == sec or who.startswith(sec + ".") or sec.startswith(who + ".")


class Cluster:
    """Everything known about one Ceph deployment (merged from all inputs)."""

    def __init__(self, ctx: Ctx, label: str, role: str = "auto") -> None:
        self.ctx, self.label, self.role_opt = ctx, label, role
        self.paths: List[Path] = []
        self.kinds: Dict[str, str] = {}
        self.real: Dict[str, Path] = {}
        self.texts: Dict[str, str] = {}
        self.entries: List[Entry] = []
        self.entities: List[Entity] = []
        self.pools: List[Dict[str, Any]] = []
        self.osd_flags: Set[str] = set()
        self.release: str = ""
        self.acls: List[Dict[str, Any]] = []
        self.mounts: List[Dict[str, Any]] = []
        self.warnings: List[Tuple[str, str, int]] = []
        self.read_errors: List[Tuple[str, str]] = []
        self.pwd_files: List[Tuple[str, str]] = []
        self.keyring_files: List[str] = []
        self.conf_files: List[str] = []
        self.role: str = role

    # ── loading ─────────────────────────────────────────────
    def add(self, p: Path) -> str:
        """Load one file; returns the detected kind ('' when not Ceph-related)."""
        disp = self.ctx.display(p)
        if disp in self.texts:
            return self.kinds.get(disp, "")
        try:
            if p.stat().st_size > 8 * 1024 * 1024:
                self.read_errors.append((disp, "file larger than 8 MiB — skipped"))
                return ""
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_errors.append((disp, str(e)))
            return ""
        name = p.name
        if re.search(r"dashboard.*(pass|pwd)|(pass|pwd).*dashboard", name, re.I) and not name.endswith(".json"):
            self.texts[disp], self.real[disp], self.kinds[disp] = text, p, "pwdfile"
            self.pwd_files.append((disp, text.strip()))
            self.paths.append(p)
            return "pwdfile"
        kind, data = sniff(text, name)
        if not kind and (name.endswith(".keyring") or name == "keyring") and "key" in text:
            kind = "keyring"
        if not kind:
            return ""
        self.texts[disp], self.real[disp], self.kinds[disp] = text, p, kind
        self.paths.append(p)
        if kind == "conf":
            self.conf_files.append(disp)
            rows, warns = parse_ini(text)
            for sec, k, v, ln in rows:
                self.entries.append(Entry(sec, norm_key(k), v, disp, ln, "conf"))
            self.entities.extend(e for e in entities_from_ini(rows, disp, "conf") if e.key)
            self.warnings.extend((disp, w, ln) for w, ln in warns)
        elif kind == "keyring":
            self.keyring_files.append(disp)
            rows, warns = parse_ini(text)
            self.entities.extend(entities_from_ini(rows, disp, "keyring"))
        elif kind == "auth_ls":
            self.entities.extend(parse_auth_ls(text, disp))
        elif kind == "auth_json":
            for d in walk_json(data):
                if "entity" in d and isinstance(d.get("caps"), dict):
                    e = Entity(str(d["entity"]), disp, 0, "auth")
                    e.key = str(d.get("key", ""))
                    e.caps = {str(k).lower(): str(v) for k, v in d["caps"].items()}
                    self.entities.append(e)
        elif kind in ("dump_text", "dump_json", "configkey"):
            rows2 = (parse_dump_text(text) if kind == "dump_text" else
                     parse_dump_json(data) if kind == "dump_json" else parse_configkey(data))
            for sec, k, v, ln in rows2:
                self.entries.append(Entry(sec, norm_key(k), v, disp, ln, "dump"))
        elif kind in ("pools", "osd_json"):
            pl, fl, rel = parse_pools_text(text, disp) if kind == "pools" else parse_osd_dump_json(data, disp)
            self.pools.extend(pl)
            self.osd_flags |= fl
            self.release = self.release or rel
        elif kind == "acl":
            self.acls.extend(parse_bucket_acl(data, disp))
        elif kind == "fstab":
            self.mounts.extend(parse_fstab(text, disp))
        return kind

    def detect_role(self) -> None:
        if self.role_opt and self.role_opt != "auto":
            self.role = self.role_opt
            return
        self.role = "unknown"
        if not self.ctx.root:
            return
        base = self.ctx.root / "var" / "lib" / "ceph"

        def has(sub: str) -> bool:
            d = base / sub
            try:
                return d.is_dir() and any(d.iterdir())
            except OSError:
                return False
        if has("mon") or has("mgr"):
            self.role = "mon"
        elif has("osd"):
            self.role = "osd"
        elif has("mds"):
            self.role = "mds"
        elif has("radosgw"):
            self.role = "rgw"
        elif self.conf_files or self.keyring_files:
            self.role = "client"

    # ── lookups ─────────────────────────────────────────────
    @property
    def has_config(self) -> bool:
        return any(e.src in ("conf", "dump") for e in self.entries)

    def get(self, key: str, who: str = "global") -> Optional[Entry]:
        best: Optional[Entry] = None
        br = -1
        for e in self.entries:
            if e.key != key or not _section_matches(e.section, who):
                continue
            r = _section_rank(e.section)
            if r >= br:
                best, br = e, r
        if best is None and who == "global":
            for e in self.entries:     # fall back to any section for informational lookups
                if e.key == key:
                    best = e
        return best

    def all(self, key: str) -> List[Entry]:
        return [e for e in self.entries if e.key == key]

    def mgr_opt(self, module: str, name: str) -> Optional[Entry]:
        pat = re.compile(r"^mgr/" + re.escape(module) + r"/(?:[^/]+/)?" + re.escape(name.lower()) + r"$")
        best = None
        for e in self.entries:
            if pat.match(e.key):
                best = e
        return best

    def uses(self, prefix: str) -> bool:
        return any(e.key.startswith(prefix) for e in self.entries)

    def rgw_present(self) -> bool:
        return (any(e.section.startswith(("client.rgw", "client.radosgw")) for e in self.entries)
                or any(e.key.startswith("rgw_") for e in self.entries) or self.role == "rgw")

    def dashboard_present(self) -> bool:
        if self.uses("mgr/dashboard/"):
            return True
        m = self.get("mgr_initial_modules")
        return bool(m and "dashboard" in m.value)

    def f(self, rid: str, e: Optional[Entry], evidence: str = "", **kw: Any) -> Dict[str, Any]:
        file = e.file if e else (self.conf_files[0] if self.conf_files else self.label)
        return finding(rid, evidence=evidence, file=file, line=e.line if e else 0, **kw)


def _ev(e: Optional[Entry], default: str = "") -> str:
    if e is None:
        return default
    sec = "" if e.section in ("global", "") else "[" + e.section + "] "
    return sec + e.key + " = " + e.value


def check_cephx(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not c.has_config:
        return out
    good = True
    for rid, key in (("OCP-001", "auth_cluster_required"), ("OCP-002", "auth_service_required"),
                     ("OCP-003", "auth_client_required")):
        for e in c.all(key):
            if "cephx" not in e.value.lower():
                out.append(c.f(rid, e, _ev(e)))
                good = False
    for e in c.all("auth_supported"):
        out.append(c.f("OCP-004", e, _ev(e)))
        if "cephx" not in e.value.lower():
            out.append(c.f("OCP-001", e, _ev(e) + " (overrides auth_*_required)"))
            good = False
    for rid, key in (("OCP-005", "cephx_require_signatures"), ("OCP-006", "cephx_sign_messages"),
                     ("OCP-007", "cephx_cluster_require_signatures"),
                     ("OCP-008", "cephx_service_require_signatures")):
        for e in c.all(key):
            if tb(e.value) is False:
                out.append(c.f(rid, e, _ev(e)))
    reclaim = c.all("auth_allow_insecure_global_id_reclaim")
    if reclaim:
        for e in reclaim:
            if tb(e.value) is not False:
                out.append(c.f("OCP-009", e, _ev(e)))
                good = False
    elif c.conf_files or c.uses("auth_"):
        out.append(c.f("OCP-009", None, "auth_allow_insecure_global_id_reclaim not set (default true)",
                       severity="high"))
        good = False
    for key in ("mon_warn_on_insecure_global_id_reclaim", "mon_warn_on_insecure_global_id_reclaim_allowed"):
        for e in c.all(key):
            if tb(e.value) is False:
                out.append(c.f("OCP-010", e, _ev(e)))
    for key in ("cephx_require_version", "cephx_service_require_version"):
        for e in c.all(key):
            v = to_int(e.value, 2)
            if v is not None and v < 2:
                out.append(c.f("OCP-011", e, _ev(e)))
    for key, lim in (("auth_service_ticket_ttl", 3600 * 4), ("auth_mon_ticket_ttl", 3600 * 72)):
        for e in c.all(key):
            v = to_float(e.value)
            if v is not None and v > lim:
                out.append(c.f("OCP-012", e, _ev(e) + " (> " + str(lim) + " s)"))
    for e in c.all("auth_debug"):
        if tb(e.value):
            out.append(c.f("OCP-013", e, _ev(e)))
    if good and c.get("auth_cluster_required") is not None and c.get("auth_service_required") is not None:
        out.append(c.f("OCP-014", c.get("auth_cluster_required"), "cephx required, global_id reclaim locked"))
    return out


def _modes(v: str) -> List[str]:
    return [m for m in re.split(r"[\s,]+", v.strip().lower()) if m]


def check_msgr(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not c.has_config:
        return out
    bad = False
    for rid, key in (("OCP-020", "ms_cluster_mode"), ("OCP-021", "ms_service_mode")):
        es = c.all(key)
        if not es:
            out.append(c.f(rid, None, key + " not set (default 'crc secure')"))
            bad = True
        for e in es:
            if "crc" in _modes(e.value) or "secure" not in _modes(e.value):
                out.append(c.f(rid, e, _ev(e)))
                bad = True
    es = c.all("ms_client_mode")
    if not es:
        out.append(c.f("OCP-022", None, "ms_client_mode not set (default 'crc secure')"))
    for e in es:
        md = _modes(e.value)
        if not md or md[0] != "secure":
            out.append(c.f("OCP-022", e, _ev(e)))
    for key in ("ms_mon_cluster_mode", "ms_mon_service_mode", "ms_mon_client_mode"):
        for e in c.all(key):
            if "crc" in _modes(e.value) or "secure" not in _modes(e.value):
                out.append(c.f("OCP-023", e, _ev(e)))
    for e in c.all("ms_bind_msgr2"):
        if tb(e.value) is False:
            out.append(c.f("OCP-024", e, _ev(e)))
            bad = True
    for e in c.all("ms_bind_msgr1"):
        if tb(e.value):
            out.append(c.f("OCP-025", e, _ev(e)))
    mh = c.get("mon_host")
    if mh and mh.value.strip():
        mons = parse_mon_host(mh.value)
        if mons and all(all(a[0] == "v1" for a in m) for m in mons):
            out.append(c.f("OCP-026", mh, _ev(mh)))
    for key in ("ms_crc_data", "ms_crc_header"):
        for e in c.all(key):
            if tb(e.value) is False:
                out.append(c.f("OCP-027", e, _ev(e)))
    if not bad:
        out.append(c.f("OCP-028", c.get("ms_cluster_mode"), "ms_cluster_mode / ms_service_mode = secure"))
    return out


def check_network(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not c.has_config:
        return out
    for key in ("public_addr", "public_bind_addr", "cluster_addr", "mon_addr", "addr", "host_addr"):
        for e in c.all(key):
            for a in re.split(r"[\s,]+", e.value):
                if not a:
                    continue
                a2 = re.sub(r"^(v1|v2|any):", "", a.strip("[]")).split("/")[0]
                if host_scope(split_host_port(a2)[0]) == "wildcard":
                    out.append(c.f("OCP-030", e, _ev(e)))
                    break
    pub = c.get("public_network")
    clu = c.get("cluster_network")
    if c.conf_files and c.role not in ("client",):
        if pub is None:
            out.append(c.f("OCP-031", None, "public_network absent"))
        if clu is None:
            out.append(c.f("OCP-032", None, "cluster_network absent"))
    for e in (pub, clu):
        if e is None:
            continue
        for net in re.split(r"[\s,]+", e.value):
            try:
                n = ipaddress.ip_network(net, strict=False)
            except ValueError:
                continue
            if n.prefixlen == 0:
                out.append(c.f("OCP-033", e, _ev(e)))
    if pub and clu and set(re.split(r"[\s,]+", pub.value)) == set(re.split(r"[\s,]+", clu.value)):
        out.append(c.f("OCP-034", clu, _ev(clu)))
    mh = c.get("mon_host")
    if mh and mh.value.strip():
        mons = parse_mon_host(mh.value)
        pubs = [a[1] for m in mons for a in m if host_scope(a[1]) == "public"]
        if pubs:
            out.append(c.f("OCP-035", mh, "public monitor address(es): " + ", ".join(sorted(set(pubs)))))
        if any(host_scope(a[1]) == "wildcard" for m in mons for a in m):
            out.append(c.f("OCP-030", mh, _ev(mh)))
        n = len(mons)
        if 0 < n < int(CONFIG.get("min_mons", 3)):
            dns = all(host_scope(a[1]) == "hostname" for m in mons for a in m)
            if not (n == 1 and dns):   # a single DNS name may be a round-robin / SRV record
                out.append(c.f("OCP-036", mh, str(n) + " monitor(s) in mon_host"))
        if n >= 2 and n % 2 == 0:
            out.append(c.f("OCP-037", mh, str(n) + " monitors in mon_host"))
    for e in c.all("mon_clock_drift_allowed"):
        v = to_float(e.value)
        if v is not None and v > 0.5:
            out.append(c.f("OCP-038", e, _ev(e)))
    return out


def _cap_items(v: str) -> List[str]:
    return [x.strip().strip('"').strip("'") for x in re.split(r",\s*(?=allow|profile)", v or "") if x.strip()]


def _scoped(item: str) -> bool:
    return bool(re.search(r"\b(pool|namespace|object_prefix|path|network)\s*=", item)) or \
        bool(re.search(r"\btag\s+\S+\s+\S+=", item))


def _ef(rid: str, e: Entity, svc: str, it: str, **kw: Any) -> Dict[str, Any]:
    return finding(rid, evidence=e.name + " " + svc + " '" + it + "'", file=e.file, line=e.line, **kw)


def check_caps(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for e in c.entities:
        name = e.name.lower()
        exempt = bool(_EXEMPT_CAP_ENTITIES.match(name))
        rgw_like = bool(re.match(r"^client\.(rgw|radosgw)\.", name))
        daemon = bool(_DAEMON_ENTITY_RE.match(name)) or name == "client.admin"
        for svc, v in e.caps.items():
            for it in _cap_items(v):
                low = it.lower().strip()
                allstar = bool(re.match(r"^allow\s+\*$", low))
                if svc == "mon":
                    if allstar and not exempt:
                        out.append(_ef("OCP-044", e, svc, it))
                    elif re.match(r"^allow\s+r?w", low) and not exempt and not rgw_like:
                        out.append(_ef("OCP-049", e, svc, it))
                    if (re.search(r"command\s*=?[^a-z]*(auth\b|config-key)", low) or
                            re.search(r"service\s+config-key", low)) and name != "client.admin":
                        out.append(_ef("OCP-050", e, svc, it))
                elif svc == "osd" and not daemon:
                    if allstar:
                        out.append(_ef("OCP-045", e, svc, it))
                    elif not _scoped(it) and re.match(r"^(allow\s+[rwx*]+|profile\s+(rbd|rbd-read-only))", low) \
                            and not name.startswith("client.bootstrap"):
                        out.append(_ef("OCP-048", e, svc, it))
                elif svc == "mgr" and allstar and not exempt:
                    out.append(_ef("OCP-046", e, svc, it))
                elif svc == "mds" and name.startswith("client.") and not exempt and \
                        re.match(r"^allow\s+(rw|\*|rwp|rws|rwps)\b", low) and "path=" not in low:
                    out.append(_ef("OCP-047", e, svc, it))
    return out


def check_entities(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen_keys: Dict[str, List[str]] = {}
    for e in c.entities:
        if not e.key:
            continue
        if not cephx_key_ok(e.key):
            out.append(finding("OCP-052", evidence=e.name + " key " + mask_secret(e.key), file=e.file, line=e.line))
        names = seen_keys.setdefault(e.key, [])
        if e.name.lower() not in names:
            names.append(e.name.lower())
    for k, names in seen_keys.items():
        if len(names) > 1:
            out.append(finding("OCP-053", evidence=", ".join(names) + " share key " + mask_secret(k), file=c.label))
    for en in c.entries:
        if en.src == "conf" and en.key == "key" and en.value:
            out.append(finding("OCP-051", evidence="[" + en.section + "] key = " + mask_secret(en.value),
                               file=en.file, line=en.line))
    admin_files = sorted({e.file for e in c.entities if e.name.lower() == "client.admin" and e.src == "keyring"})
    if c.role in ("osd", "mds", "rgw", "client"):
        for fpath in admin_files:
            out.append(finding("OCP-043", evidence=fpath + " on a host detected as role '" + c.role + "'",
                               file=fpath))
    if c.role == "client":
        for e in c.entities:
            if e.name.lower().startswith("client.bootstrap") and e.src == "keyring":
                out.append(finding("OCP-054", evidence=e.name, file=e.file, line=e.line))
    if c.entities:
        out.append(finding("OCP-056", evidence=str(len(c.entities)) + " entities: " +
                           ", ".join(sorted({e.name for e in c.entities}))[:160], file=c.label))
    return out


def check_keyring_perms(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True) or not c.keyring_files:
        return out
    clean = True
    for disp in c.keyring_files:
        p = c.real[disp]
        m = mode_str(p)
        if is_world_writable(p):
            out.append(finding("OCP-042", evidence=disp + " mode " + m, file=disp))
            clean = False
        if is_world_readable(p):
            out.append(finding("OCP-040", evidence=disp + " mode " + m, file=disp))
            clean = False
        elif is_group_readable(p):
            out.append(finding("OCP-041", evidence=disp + " mode " + m, file=disp))
    if clean:
        out.append(finding("OCP-057", evidence=str(len(c.keyring_files)) + " keyring(s) not world-accessible",
                           file=c.label))
    return out


def check_dashboard(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if c.dashboard_present():
        e = c.mgr_opt("dashboard", "ssl")
        if e is not None and tb(e.value) is False:
            out.append(c.f("OCP-060", e, _ev(e)))
        e = c.mgr_opt("dashboard", "server_addr")
        if e is not None and host_scope(e.value) == "wildcard":
            out.append(c.f("OCP-061", e, _ev(e)))
        e = c.mgr_opt("dashboard", "PWD_POLICY_ENABLED")
        if e is not None and tb(e.value) is False:
            out.append(c.f("OCP-062", e, _ev(e)))
        e = c.mgr_opt("dashboard", "PWD_POLICY_MIN_LENGTH")
        mn = int(CONFIG.get("min_pwd_length", 12))
        v = (to_int(e.value, 8) or 0) if e else 8
        if v < mn:
            out.append(c.f("OCP-063", e, _ev(e, "PWD_POLICY_MIN_LENGTH default 8") + " (< " + str(mn) + ")"))
        e = c.mgr_opt("dashboard", "USER_PWD_EXPIRATION_SPAN")
        if e is None or (to_int(e.value, 0) or 0) == 0:
            out.append(c.f("OCP-064", e, _ev(e, "USER_PWD_EXPIRATION_SPAN default 0")))
        e = c.mgr_opt("dashboard", "ACCOUNT_LOCKOUT_ATTEMPTS")
        if e is not None and (to_int(e.value, 10) or 0) <= 0:
            out.append(c.f("OCP-065", e, _ev(e)))
        e = c.mgr_opt("dashboard", "JWT_TOKEN_TTL")
        if e is not None and (to_int(e.value, 0) or 0) > int(CONFIG.get("max_jwt_ttl_s", 28800)):
            out.append(c.f("OCP-066", e, _ev(e)))
        for name, rid in (("GRAFANA_API_SSL_VERIFY", "OCP-068"), ("RGW_API_SSL_VERIFY", "OCP-069")):
            e = c.mgr_opt("dashboard", name)
            if e is not None and tb(e.value) is False:
                out.append(c.f(rid, e, _ev(e)))
        e = c.mgr_opt("dashboard", "AUDIT_API_ENABLED")
        if e is None or tb(e.value) is not True:
            out.append(c.f("OCP-072", e, _ev(e, "AUDIT_API_ENABLED default false")))
        acc = c.mgr_opt("dashboard", "accessdb_v2") or c.mgr_opt("dashboard", "accessdb_v1")
        if acc is not None:
            try:
                db = json.loads(acc.value)
                users = (db.get("users") or {}) if isinstance(db, dict) else {}
                if "admin" in users:
                    out.append(c.f("OCP-074", acc, "dashboard user 'admin' present in " + acc.key))
            except ValueError:
                pass
    for disp, pw in c.pwd_files:
        first = pw.splitlines()[0].strip() if pw else ""
        if first.lower() in _WEAK_PASSWORDS or len(first) < 8:
            out.append(finding("OCP-067", evidence=disp + " holds weak password " + mask_secret(first), file=disp))
        if CONFIG.get("check_perms", True) and is_world_readable(c.real[disp]):
            out.append(finding("OCP-141", evidence=disp + " mode " + mode_str(c.real[disp]), file=disp))
    e = c.mgr_opt("prometheus", "server_addr")
    if e is not None and host_scope(e.value) == "wildcard":
        out.append(c.f("OCP-070", e, _ev(e)))
    restful = False
    for e in c.entries:
        k = e.key
        if re.match(r"^mgr/dashboard/(.+/)?(grafana_api_password|rgw_api_secret_key|rgw_api_access_key)$", k) \
                and e.value and not is_reference(e.value):
            out.append(c.f("OCP-071", e, k + " = " + mask_secret(e.value)))
        elif k.startswith("mgr/cephadm/ssh_identity_key") and e.value.strip() and "pub" not in k:
            out.append(c.f("OCP-075", e, k + " = " + mask_secret(e.value)))
        elif k == "mgr/cephadm/registry_password" and e.value:
            out.append(c.f("OCP-076", e, k + " = " + mask_secret(e.value)))
        elif not restful and (k.startswith("mgr/restful/") or (k == "mgr_initial_modules" and "restful" in e.value)):
            out.append(c.f("OCP-073", e, k))
            restful = True
    return out


def check_rgw(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    fronts = c.all("rgw_frontends")
    for e in fronts:
        fes = parse_frontends(e.value)
        tls = [h for fe in fes for h in fe["tls"]]
        plain = [h for fe in fes for h in fe["plain"]]
        if any(fe["type"] == "civetweb" for fe in fes):
            out.append(c.f("OCP-082", e, _ev(e)))
        if not tls:
            if plain and all(host_scope(h) == "loopback" for h in plain):
                continue   # TLS terminated by a local reverse proxy
            out.append(c.f("OCP-080", e, _ev(e)))
        elif any(host_scope(h) != "loopback" for h in plain):
            out.append(c.f("OCP-081", e, _ev(e)))
        for fe in fes:
            so = " ".join(fe["opts"].get("ssl_options", []))
            sc = " ".join(fe["opts"].get("ssl_ciphers", []))
            if fe["tls"] and so and not ("no_tlsv1_1" in so and re.search(r"no_tlsv1(?!_)", so)):
                out.append(c.f("OCP-097", e, "ssl_options=" + so))
            if sc and re.search(r"(?<![!-])(RC4|3DES|DES-CBC|NULL|EXPORT|MD5|aNULL)", sc):
                out.append(c.f("OCP-097", e, "ssl_ciphers=" + sc))
    if not fronts and c.conf_files and any(e.section.startswith(("client.rgw", "client.radosgw"))
                                           for e in c.entries):
        out.append(c.f("OCP-080", None, "rgw_frontends not set (default 'beast port=7480', plain HTTP)"))
    for e in c.all("rgw_keystone_verify_ssl"):
        if tb(e.value) is False:
            out.append(c.f("OCP-083", e, _ev(e)))
    for e in c.all("rgw_keystone_admin_password") + c.all("rgw_keystone_admin_token"):
        if e.value and not is_reference(e.value):
            out.append(c.f("OCP-084", e, e.key + " = " + mask_secret(e.value)))
    for e in c.all("rgw_keystone_url"):
        if e.value.lower().startswith("http://"):
            out.append(c.f("OCP-085", e, _ev(e)))
    for e in c.all("rgw_keystone_api_version"):
        if e.value.strip() == "2":
            out.append(c.f("OCP-086", e, _ev(e)))
    for e in c.all("rgw_ldap_uri"):
        if e.value.lower().startswith("ldap://"):
            out.append(c.f("OCP-087", e, _ev(e)))
    for e in c.all("rgw_crypt_require_ssl"):
        if tb(e.value) is False:
            out.append(c.f("OCP-088", e, _ev(e)))
    for e in c.all("rgw_crypt_default_encryption_key"):
        if e.value:
            out.append(c.f("OCP-089", e, e.key + " = " + mask_secret(e.value)))
    for e in c.all("rgw_crypt_s3_kms_backend"):
        if e.value.strip().lower() == "testing":
            out.append(c.f("OCP-090", e, _ev(e)))
    for e in c.all("rgw_crypt_s3_kms_encryption_keys"):
        if e.value:
            out.append(c.f("OCP-090", e, e.key + " = " + mask_secret(e.value)))
    for e in c.all("rgw_enable_static_website"):
        if tb(e.value):
            out.append(c.f("OCP-091", e, _ev(e)))
    for e in c.all("rgw_verify_ssl"):
        if tb(e.value) is False:
            out.append(c.f("OCP-092", e, _ev(e)))
    for a in c.acls:
        sev = "critical" if a["perm"] in ("WRITE", "FULL_CONTROL", "WRITE_ACP") else "high"
        out.append(finding("OCP-093", evidence="bucket " + a["bucket"] + ": " + a["group"] + " → " + a["perm"],
                           file=a["file"], severity=sev))
    if c.rgw_present() and c.has_config:
        ops = c.all("rgw_enable_ops_log")
        if not ops or all(tb(e.value) is not True for e in ops):
            out.append(c.f("OCP-094", ops[0] if ops else None,
                           _ev(ops[0]) if ops else "rgw_enable_ops_log not set (default false)"))
    for e in c.all("rgw_log_http_headers"):
        if re.search(r"(authorization|x_auth_token|x-auth-token|x_amz_security_token)", e.value, re.I):
            out.append(c.f("OCP-095", e, _ev(e)))
    for e in c.all("rgw_trust_forwarded_https"):
        if tb(e.value):
            fes = [fe for x in fronts for fe in parse_frontends(x.value)]
            if not fes or any(host_scope(h) != "loopback" for fe in fes for h in fe["plain"] + fe["tls"]):
                out.append(c.f("OCP-096", e, _ev(e) + " while RGW listens on a non-loopback address"))
    for e in c.all("rgw_sts_key"):
        if e.value:
            weak = len(e.value) != 16 or len(set(e.value)) < 8
            out.append(c.f("OCP-098", e, "rgw_sts_key = " + mask_secret(e.value) +
                           (" (weak: length " + str(len(e.value)) + ")" if weak else " (inline)"),
                           severity="high" if weak else "low"))
    for e in c.all("rgw_relaxed_s3_bucket_names"):
        if tb(e.value):
            out.append(c.f("OCP-099", e, _ev(e)))
    return out


def check_cephfs(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for m in c.mounts:
        o = m["opts"]
        ev = m["source"] + " " + m["mount"]
        if o.get("secret"):
            out.append(finding("OCP-055", evidence=ev + " secret=" + mask_secret(o["secret"]), file=m["file"],
                               line=m["line"]))
            rp = c.real.get(m["file"])
            if CONFIG.get("check_perms", True) and rp is not None and is_world_readable(rp):
                out.append(finding("OCP-141", evidence=m["file"] + " mode " + mode_str(rp) +
                                   " (fstab with inline cephx secret)", file=m["file"], line=m["line"]))
        if m["type"] == "ceph" and (o.get("ms_mode", "") not in ("secure", "prefer-secure")
                                    or ":6789" in m["source"]):
            out.append(finding("OCP-100", evidence=ev + " ms_mode=" + (o.get("ms_mode") or "<unset>"),
                               file=m["file"], line=m["line"]))
        if o.get("name") == "admin" or re.match(r"^admin@", m["source"]):
            out.append(finding("OCP-103", evidence=ev + " name=admin", file=m["file"], line=m["line"]))
    for key in ("mds_session_blocklist_on_evict", "mds_session_blocklist_on_timeout",
                "mds_session_blacklist_on_evict", "mds_session_blacklist_on_timeout"):
        for e in c.all(key):
            if tb(e.value) is False:
                out.append(c.f("OCP-101", e, _ev(e)))
    for e in c.all("client_permissions"):
        if tb(e.value) is False:
            out.append(c.f("OCP-102", e, _ev(e)))
    return out


def check_data(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    minr = int(CONFIG.get("min_replicas", 3))
    for p in c.pools:
        ev = ("pool '" + p["name"] + "' " + p["type"] + " size " + str(p["size"]) +
              " min_size " + str(p["min_size"]))
        if p["type"] == "replicated":
            if 0 < p["size"] < minr:
                out.append(finding("OCP-110", evidence=ev, file=p["file"], line=p["line"],
                                   severity="high" if p["size"] == 1 else None))
            if p["min_size"] == 1 and p["size"] > 1:
                out.append(finding("OCP-111", evidence=ev, file=p["file"], line=p["line"]))
        elif p["size"]:
            if p["size"] <= 3:
                out.append(finding("OCP-115", evidence=ev + " (k+m <= 3 implies m <= 1)", file=p["file"],
                                   line=p["line"]))
            elif p["min_size"] and p["size"] - p["min_size"] >= 2 and p["min_size"] <= 2:
                out.append(finding("OCP-115", evidence=ev + " (min_size probably equals k)", file=p["file"],
                                   line=p["line"]))
    if c.pools:
        out.append(finding("OCP-123", evidence=str(len(c.pools)) + " pools: " +
                           ", ".join(p["name"] for p in c.pools)[:160], file=c.pools[0]["file"]))
    for e in c.all("mon_allow_pool_delete"):
        if tb(e.value):
            out.append(c.f("OCP-112", e, _ev(e)))
    for e in c.all("osd_pool_default_size"):
        v = to_int(e.value)
        if v is not None and 0 < v < minr:
            out.append(c.f("OCP-113", e, _ev(e)))
    for e in c.all("osd_pool_default_min_size"):
        if to_int(e.value) == 1:
            out.append(c.f("OCP-114", e, _ev(e)))
    for e in c.all("mon_allow_pool_size_one"):
        if tb(e.value):
            out.append(c.f("OCP-116", e, _ev(e)))
    for e in c.all("mon_warn_on_pool_no_redundancy"):
        if tb(e.value) is False:
            out.append(c.f("OCP-116", e, _ev(e) + " (no-redundancy health warning muted)", severity="medium",
                           title="Pool no-redundancy warning muted"))
    for e in c.all("bluestore_csum_type"):
        if e.value.strip().lower() == "none":
            out.append(c.f("OCP-118", e, _ev(e)))
    for e in c.all("mon_osd_down_out_interval"):
        if to_int(e.value) == 0:
            out.append(c.f("OCP-121", e, _ev(e)))
    scrub = sorted(c.osd_flags & {"noscrub", "nodeep-scrub"})
    if scrub:
        out.append(finding("OCP-119", evidence="osdmap flags: " + ",".join(scrub), file=c.label))
    maint = sorted(c.osd_flags & set(_MAINT_FLAGS))
    if maint:
        out.append(finding("OCP-120", evidence="osdmap flags: " + ",".join(maint), file=c.label))
    if c.release and c.release.lower() in _OLD_RELEASES:
        out.append(finding("OCP-122", evidence="require_osd_release " + c.release, file=c.label))
    if (c.has_config and c.role != "client") or c.pools:
        blob = "\n".join(t for d, t in c.texts.items() if c.kinds.get(d) != "pwdfile").lower()
        hinted = re.search(r"dmcrypt|dm-crypt|encrypted\s*[:=]\s*true|\bluks\b", blob) is not None
        if c.ctx.root:
            for d in ("etc/ceph/dmcrypt-keys", "var/lib/ceph/osd-lockbox"):
                if (c.ctx.root / d).exists():
                    hinted = True
        if hinted:
            out.append(finding("OCP-124", evidence="dm-crypt / LUKS reference found", file=c.label))
        else:
            out.append(finding("OCP-117", evidence="no dmcrypt / LUKS / 'encrypted: true' reference in inputs",
                               file=c.label))
    return out


def check_logging(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for e in c.all("debug_auth"):
        if debug_level(e.value) >= 10:
            out.append(c.f("OCP-130", e, _ev(e)))
    for e in c.all("debug_ms"):
        if debug_level(e.value) >= 10:
            out.append(c.f("OCP-131", e, _ev(e)))
    for e in c.all("debug_rgw"):
        if debug_level(e.value) >= 20:
            out.append(c.f("OCP-132", e, _ev(e)))
    for key in ("debug_mon", "debug_osd", "debug_mds", "debug_mgr", "debug_client", "debug_paxos",
                "debug_bluestore", "debug_rados", "debug_rbd"):
        for e in c.all(key):
            if debug_level(e.value) >= 20:
                out.append(c.f("OCP-133", e, _ev(e)))
    for e in c.all("clog_to_monitors"):
        if tb(e.value) is False:
            out.append(c.f("OCP-134", e, _ev(e)))
    for e in c.all("admin_socket"):
        if e.value.startswith(("/tmp", "/var/tmp", "/dev/shm")):
            out.append(c.f("OCP-135", e, _ev(e)))
    for e in c.all("admin_socket_mode"):
        try:
            m = int(e.value.strip(), 8)
        except ValueError:
            continue
        if m & 0o006:
            out.append(c.f("OCP-135", e, _ev(e)))
    for e in c.all("log_file"):
        if e.value.startswith(("/tmp", "/var/tmp", "/dev/shm")):
            out.append(c.f("OCP-136", e, _ev(e)))
    return out


_SPECIFIC_SECRET_KEYS: Set[str] = {
    "rgw_keystone_admin_password", "rgw_keystone_admin_token", "rgw_crypt_default_encryption_key",
    "rgw_crypt_s3_kms_encryption_keys", "rgw_sts_key", "key"}


def check_secrets(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    secret_files: Set[str] = set()
    for e in c.entries:
        k = e.key
        base = k.split("/")[-1]
        if not e.value or is_reference(e.value):
            continue
        if k in _SPECIFIC_SECRET_KEYS or k.startswith(("mgr/dashboard/", "mgr/cephadm/")):
            if k in _SPECIFIC_SECRET_KEYS or (_SECRET_NAME_RE.search(base) and not _SECRET_EXEMPT_RE.search(base)):
                secret_files.add(e.file)
            continue
        if _SECRET_NAME_RE.search(base) and not _SECRET_EXEMPT_RE.search(base) and tb(e.value) is None \
                and not re.fullmatch(r"[\d.]+", e.value):
            sec = "[" + e.section + "] " if e.section not in ("global", "") else ""
            out.append(c.f("OCP-142", e, sec + k + " = " + mask_secret(e.value)))
            secret_files.add(e.file)
    for m in c.mounts:
        if m["opts"].get("secret"):
            secret_files.discard(m["file"])      # already reported by OCP-055 / OCP-141
    if CONFIG.get("check_perms", True):
        for disp in sorted(secret_files):
            p = c.real.get(disp)
            if p is not None and is_world_readable(p) and c.kinds.get(disp) != "keyring":
                out.append(finding("OCP-141", evidence=disp + " mode " + mode_str(p) + " contains secrets",
                                   file=disp))
        for disp in c.conf_files:
            p = c.real[disp]
            if is_world_writable(p):
                out.append(finding("OCP-140", evidence=disp + " mode " + mode_str(p), file=disp))
    return out


def check_hygiene(c: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for disp, w, ln in c.warnings[:20]:
        out.append(finding("OCP-146", evidence=w, file=disp, line=ln))
    prefixes = ("auth_", "cephx_", "ms_", "rgw_crypt", "rgw_keystone", "mon_allow", "rgw_ldap", "mon_warn_on_ins")
    for e in c.entries:
        if e.src != "conf":
            continue
        k = e.key
        if k == "osd_objectstore" and e.value.strip().lower() == "filestore":
            out.append(c.f("OCP-143", e, _ev(e) + " → bluestore (filestore removed in Reef)"))
        elif k in _DEPRECATED_OPTIONS and k != "auth_supported":
            out.append(c.f("OCP-143", e, k + " → " + _DEPRECATED_OPTIONS[k]))
        if k.startswith(prefixes) and k not in SECURITY_OPTIONS:
            m = difflib.get_close_matches(k, sorted(SECURITY_OPTIONS), n=1, cutoff=0.86)
            if m and m[0] != k:
                out.append(c.f("OCP-144", e, k + " → did you mean " + m[0] + "?"))
    if c.conf_files and c.get("fsid") is None and c.role != "client":
        out.append(c.f("OCP-145", None, "no fsid in " + ", ".join(c.conf_files)))
    return out
