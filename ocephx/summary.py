from __future__ import annotations

from typing import Any, Dict

from .cluster import Cluster, check_caps, check_cephfs, check_cephx, check_dashboard, check_data, check_entities, check_hygiene, check_keyring_perms, check_logging, check_msgr, check_network, check_rgw, check_secrets
from .values import parse_frontends, parse_mon_host

def cluster_summary(c: Cluster) -> Dict[str, Any]:
    def v(key: str, default: str = "-") -> str:
        e = c.get(key)
        return e.value if e else default
    mh = c.get("mon_host")
    mons = parse_mon_host(mh.value) if mh else []
    fes = [fe["type"] + (" tls" if fe["tls"] else "") + (" plain" if fe["plain"] else "")
           for e in c.all("rgw_frontends") for fe in parse_frontends(e.value)]
    return {
        "role": ("Ceph " + c.role + " host") if c.role not in ("unknown", "") else "Ceph configuration set",
        "host_role": c.role,
        "files": len(c.paths),
        "fsid": v("fsid"),
        "monitors": len(mons),
        "auth": "/".join(v(k, "cephx") for k in ("auth_cluster_required", "auth_service_required",
                                                 "auth_client_required")),
        "ms_cluster_mode": v("ms_cluster_mode", "crc secure (default)"),
        "ms_service_mode": v("ms_service_mode", "crc secure (default)"),
        "gid_reclaim": v("auth_allow_insecure_global_id_reclaim", "allowed (default)"),
        "entities": len(c.entities),
        "keyrings": len(c.keyring_files),
        "pools": len(c.pools),
        "rgw_frontends": ", ".join(fes) or "-",
        "dashboard": "present" if c.dashboard_present() else "-",
        "cephfs_mounts": len(c.mounts),
    }


_CHECKS = (check_cephx, check_msgr, check_network, check_caps, check_entities, check_keyring_perms,
           check_dashboard, check_rgw, check_cephfs, check_data, check_logging, check_secrets, check_hygiene)
