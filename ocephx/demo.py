from __future__ import annotations

import base64
import json
import os
import re
import shutil
import tempfile
import textwrap
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .audit import audit_targets, build_cluster
from .configuration import CONFIG
from .findings import CATEGORIES
from .hardened_templates import HARDENED_TEMPLATES
from .paths import Ctx
from .rendering import EXPORTERS, render_result
from .rules import RULES
from .ui import err, info, ok, print_header, section
from .values import mask_secret

def make_cephx_key() -> str:
    """A fresh cephx CryptoKey: type(1) · created(sec,nsec) · len(16) · secret."""
    now = int(time.time())
    raw = (bytes([1, 0]) + now.to_bytes(4, "little") + (0).to_bytes(4, "little") +
           (16).to_bytes(2, "little") + os.urandom(16))
    return base64.b64encode(raw).decode()


_DEMO_SECRETS: List[str] = [
    "Keyst0neDemoPass!2024", "4YSmvJtBv0aZ7geVgAsdpRnLBEwWSWlMIGnRS8a9TSA=", "Graf4naDemoSecret",
    "Regi5tryDemoSecret", "LdapB1ndDemoSecret",
]


_DEMO_CONF_WEAK = """# OCephX demo — deliberately insecure ceph.conf
[global]
fsid = 9d6f1d3a-1111-2222-3333-444455556666
mon_host = 10.0.0.1:6789,10.0.0.2:6789
public_addr = 0.0.0.0
public_network = 0.0.0.0/0
auth_cluster_required = none
auth_service_required = none
auth client required = none
cephx_require_signatures = false
cephx_sign_messages = false
auth_allow_insecure_global_id_reclaim = true
mon_warn_on_insecure_global_id_reclaim_allowed = false
ms_cluster_mode = crc
ms_service_mode = crc secure
ms_client_mode = crc
ms_bind_msgr2 = false
mon_allow_pool_delete = true
mon_allow_pool_size_one = true
osd_pool_default_size = 2
osd_pool_default_min_size = 1
debug_auth = 20/20
debug_ms = 20/20
admin_socket = /tmp/$cluster-$name.asok
bluestore_csum_type = none
rgw_ldap_secret_value = LdapB1ndDemoSecret

[mds]
mds_session_blocklist_on_evict = false

[client.app]
key = @K2@

[client.rgw.gw1]
rgw_frontends = beast port=80
rgw_keystone_url = http://keystone.example:5000
rgw_keystone_verify_ssl = false
rgw_keystone_admin_password = Keyst0neDemoPass!2024
rgw_keystone_api_version = 2
rgw_crypt_require_ssl = false
rgw_crypt_default_encryption_key = 4YSmvJtBv0aZ7geVgAsdpRnLBEwWSWlMIGnRS8a9TSA=
rgw_sts_key = shortkey
rgw_log_http_headers = http_x_forwarded_for, http_authorization
rgw_trust_forwarded_https = true
debug_rgw = 20
"""


_DEMO_ADMIN_KEYRING = """[client.admin]
\tkey = @K1@
\tcaps mds = "allow *"
\tcaps mgr = "allow *"
\tcaps mon = "allow *"
\tcaps osd = "allow *"
"""


_DEMO_APP_KEYRING = """[client.app]
\tkey = @K2@
\tcaps mon = "allow *"
\tcaps mgr = "allow *"
\tcaps osd = "allow *"
\tcaps mds = "allow rw"
[client.backup]
\tkey = @K2@
\tcaps mon = "allow rw, allow command \\"config-key get\\""
\tcaps osd = "allow rwx"
"""


_DEMO_OSD_KEYRING = """[osd.0]
\tkey = @K3@
"""


_DEMO_FSTAB = """# OCephX demo /etc/fstab
UUID=1111-2222 / ext4 defaults 0 1
10.0.0.1:6789:/ /mnt/cephfs ceph name=admin,secret=@K1@,_netdev 0 0
"""


_DEMO_DUMP = """WHO     MASK  LEVEL     OPTION                                  VALUE              RO
global        advanced  ms_mon_cluster_mode                     crc
global        dev       auth_debug                              true
mon           advanced  mon_clock_drift_allowed                 2.0
client        advanced  client_permissions                      false
mgr           advanced  mgr/dashboard/ssl                       false              *
mgr           advanced  mgr/dashboard/server_addr               0.0.0.0            *
mgr           advanced  mgr/dashboard/PWD_POLICY_ENABLED        false              *
mgr           advanced  mgr/dashboard/ACCOUNT_LOCKOUT_ATTEMPTS  0                  *
mgr           advanced  mgr/dashboard/JWT_TOKEN_TTL             604800             *
mgr           advanced  mgr/dashboard/GRAFANA_API_SSL_VERIFY    false              *
mgr           advanced  mgr/dashboard/GRAFANA_API_PASSWORD      Graf4naDemoSecret  *
mgr           advanced  mgr/cephadm/registry_password           Regi5tryDemoSecret *
mgr           advanced  mgr/prometheus/server_addr              0.0.0.0            *
"""


_DEMO_POOLS = """pool 1 'rbd' replicated size 2 min_size 1 crush_rule 0 object_hash rjenkins pg_num 32 flags hashpspool stripe_width 0 application rbd
pool 2 'cephfs_data' replicated size 1 min_size 1 crush_rule 0 object_hash rjenkins pg_num 32 flags hashpspool stripe_width 0 application cephfs
pool 3 'ec-archive' erasure profile k2m1 size 3 min_size 2 crush_rule 1 object_hash rjenkins pg_num 32 flags hashpspool stripe_width 8192 application rgw
flags noout,nodeep-scrub,sortbitwise,recovery_deletes
require_osd_release nautilus
"""


_DEMO_ACL = """{"Bucket": "public-assets", "Owner": {"ID": "web"},
 "Grants": [{"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
             "Permission": "WRITE"},
            {"Grantee": {"Type": "CanonicalUser", "ID": "web"}, "Permission": "FULL_CONTROL"}]}
"""


_DEMO_POOLS_HARD = """pool 1 'rbd' replicated size 3 min_size 2 crush_rule 0 object_hash rjenkins pg_num 32 flags hashpspool,nodelete stripe_width 0 application rbd
pool 2 'ec-archive' erasure profile k4m2 size 6 min_size 5 crush_rule 1 object_hash rjenkins pg_num 32 flags hashpspool stripe_width 16384 application rgw
flags sortbitwise,recovery_deletes,purged_snapdirs,pglog_hardlimit
require_osd_release reef
"""


_DEMO_EXPECT: List[Tuple[str, str]] = [
    ("OCP-001", "auth_cluster_required = none"), ("OCP-002", "auth_service_required = none"),
    ("OCP-003", "auth client required = none"), ("OCP-005", "signatures not required"),
    ("OCP-006", "cephx_sign_messages = false"), ("OCP-009", "insecure global_id reclaim (CVE-2021-20288)"),
    ("OCP-010", "reclaim warning muted"), ("OCP-013", "auth_debug true (config dump)"),
    ("OCP-020", "ms_cluster_mode crc"), ("OCP-021", "ms_service_mode crc secure"),
    ("OCP-022", "ms_client_mode crc"), ("OCP-023", "ms_mon_cluster_mode crc"), ("OCP-024", "msgr2 disabled"),
    ("OCP-026", "mon_host v1-only"), ("OCP-030", "public_addr 0.0.0.0"), ("OCP-033", "public_network 0.0.0.0/0"),
    ("OCP-036", "two monitors"), ("OCP-037", "even monitor count"), ("OCP-038", "clock drift 2.0 s"),
    ("OCP-040", "admin keyring 0644"), ("OCP-041", "app keyring 0640"),
    ("OCP-043", "client.admin keyring on OSD host"), ("OCP-044", "client.app mon 'allow *'"),
    ("OCP-045", "client.app osd 'allow *'"), ("OCP-046", "client.app mgr 'allow *'"),
    ("OCP-047", "client.app mds 'allow rw' without path"), ("OCP-048", "client.backup osd 'allow rwx'"),
    ("OCP-049", "client.backup mon 'allow rw'"), ("OCP-050", "config-key command cap"),
    ("OCP-051", "key = in ceph.conf"), ("OCP-053", "client.app / client.backup share a key"),
    ("OCP-055", "fstab secret="), ("OCP-060", "dashboard ssl false"), ("OCP-061", "dashboard 0.0.0.0"),
    ("OCP-062", "password policy disabled"), ("OCP-063", "min length default 8"),
    ("OCP-065", "lockout disabled"), ("OCP-066", "JWT TTL 7 days"), ("OCP-067", "dashboard password 'admin'"),
    ("OCP-068", "Grafana TLS verify off"), ("OCP-070", "prometheus 0.0.0.0"),
    ("OCP-071", "Grafana password in dump"), ("OCP-076", "registry password in dump"),
    ("OCP-080", "beast port=80 only"), ("OCP-083", "keystone verify off"), ("OCP-084", "keystone admin pw"),
    ("OCP-085", "keystone http://"), ("OCP-086", "keystone v2"), ("OCP-088", "rgw_crypt_require_ssl false"),
    ("OCP-089", "static SSE key"), ("OCP-093", "AllUsers WRITE on bucket"), ("OCP-094", "ops log off"),
    ("OCP-095", "authorization header logged"), ("OCP-096", "trust forwarded https on 0.0.0.0"),
    ("OCP-098", "short STS key"), ("OCP-100", "CephFS mount without ms_mode=secure"),
    ("OCP-101", "blocklist on evict off"), ("OCP-102", "client_permissions false"),
    ("OCP-103", "mount as admin"), ("OCP-110", "pool size 2 / 1"), ("OCP-111", "min_size 1"),
    ("OCP-112", "pool delete allowed"), ("OCP-113", "default size 2"), ("OCP-114", "default min_size 1"),
    ("OCP-115", "EC k2m1"), ("OCP-116", "size-one pools allowed"), ("OCP-117", "no dm-crypt evidence"),
    ("OCP-118", "bluestore csum none"), ("OCP-119", "nodeep-scrub"), ("OCP-120", "noout"),
    ("OCP-122", "require_osd_release nautilus"), ("OCP-130", "debug_auth 20"), ("OCP-131", "debug_ms 20"),
    ("OCP-132", "debug_rgw 20"), ("OCP-135", "admin socket in /tmp"), ("OCP-140", "ceph.conf 0666"),
    ("OCP-141", "secret-bearing file world-readable"), ("OCP-142", "rgw_ldap_secret_value inline"),
]


_DEMO_EXPECT_PASS: List[str] = ["OCP-014", "OCP-028", "OCP-057", "OCP-124"]


def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p


def _demo_build(tmp: Path) -> Dict[str, Path]:
    keys = {"@K1@": make_cephx_key(), "@K2@": make_cephx_key(), "@K3@": make_cephx_key()}
    _DEMO_SECRETS.extend(keys.values())

    def sub(t: str) -> str:
        for k, v in keys.items():
            t = t.replace(k, v)
        return t
    w, h = tmp / "weak", tmp / "hard"
    (w / "var" / "lib" / "ceph" / "osd" / "ceph-0").mkdir(parents=True)
    _demo_write(w / "etc" / "ceph" / "ceph.conf", sub(_DEMO_CONF_WEAK), 0o666)
    _demo_write(w / "etc" / "ceph" / "ceph.client.admin.keyring", sub(_DEMO_ADMIN_KEYRING), 0o644)
    _demo_write(w / "etc" / "ceph" / "ceph.client.app.keyring", sub(_DEMO_APP_KEYRING), 0o640)
    _demo_write(w / "var" / "lib" / "ceph" / "osd" / "ceph-0" / "keyring", sub(_DEMO_OSD_KEYRING), 0o600)
    _demo_write(w / "etc" / "fstab", sub(_DEMO_FSTAB), 0o644)
    _demo_write(w / "etc" / "ceph" / "config-dump.txt", _DEMO_DUMP, 0o644)
    _demo_write(w / "etc" / "ceph" / "dashboard_admin_password.txt", "admin\n", 0o644)
    _demo_write(w / "etc" / "ceph" / "osd-pool-ls-detail.txt", _DEMO_POOLS, 0o644)
    _demo_write(w / "etc" / "ceph" / "bucket-acl-public-assets.json", _DEMO_ACL, 0o644)
    # hardened: a monitor/admin node built from the shipped template
    (h / "var" / "lib" / "ceph" / "mon" / "ceph-a").mkdir(parents=True)
    _demo_write(h / "etc" / "ceph" / "ceph.conf", HARDENED_TEMPLATES["conf"][1], 0o644)
    _demo_write(h / "etc" / "ceph" / "ceph.client.admin.keyring", sub(_DEMO_ADMIN_KEYRING), 0o600)
    _demo_write(h / "etc" / "ceph" / "osd-pool-ls-detail.txt", _DEMO_POOLS_HARD, 0o644)
    _demo_write(h / "etc" / "fstab", "UUID=1111-2222 / ext4 defaults 0 1\n", 0o644)
    return {"weak": w, "hard": h}


def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ocephx-demo-"))
    rc = 0
    n_secrets = len(_DEMO_SECRETS)
    saved_role = CONFIG.get("host_role", "auto")
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        cw = build_cluster([], Ctx(str(built["weak"])), "demo-weak (OSD host)", "auto", discover_root=True)
        ch = build_cluster([], Ctx(str(built["hard"])), "demo-hardened (MON host)", "auto", discover_root=True)
        res_w = audit_targets([cw])
        res_h = audit_targets([ch])
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        rep_w = res_w["reports"][0]
        got = {f["rule"] for f in rep_w["findings"]}
        section("weak OSD host — expected detections")
        for rid, why in _DEMO_EXPECT:
            if rid in got:
                ok(rid + "  detected — " + why)
            else:
                err(rid + "  MISSED   — " + why)
                missed.append(rid)
        if rep_w["score"]["grade"] != "F":
            err("weak set graded " + rep_w["score"]["grade"] + " (expected F)")
            missed.append("grade-weak")
        section("hardened MON host (shipped template)")
        rep_h = res_h["reports"][0]
        bad = [f for f in rep_h["findings"] if f["severity"] in ("critical", "high", "medium")]
        if bad:
            for f in bad:
                err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
            missed.append("hardened-fp")
        else:
            ok("hardened set: no medium/high/critical findings (grade " + rep_h["score"]["grade"] + ")")
        goth = {f["rule"] for f in rep_h["findings"]}
        for rid in _DEMO_EXPECT_PASS:
            if rid in goth:
                ok(rid + "  recognised — " + RULES[rid]["title"])
            else:
                err(rid + "  not recognised — " + RULES[rid]["title"])
                missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — " + str(len(_DEMO_EXPECT)) + " expected detections present, hardened set clean.")
    finally:
        CONFIG["host_role"] = saved_role
        del _DEMO_SECRETS[n_secrets:]
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc


def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OCP-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
