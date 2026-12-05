from __future__ import annotations

from typing import Dict, List

from .ansi import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]


_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}


_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}


_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5


_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}


CATEGORIES: Dict[str, str] = {
    "cephx":     "cephx Authentication",
    "msgr":      "Messenger v2 / Wire Encryption",
    "network":   "Network Binding & Monitors",
    "keyring":   "Keyrings, Entities & Capabilities",
    "dashboard": "Ceph Dashboard / Manager Modules",
    "rgw":       "RADOS Gateway (S3 / Swift)",
    "cephfs":    "CephFS / MDS & Client Mounts",
    "data":      "Data Protection, Pools & Encryption",
    "logging":   "Debug Logging & Admin Sockets",
    "secrets":   "Secrets in Configuration",
    "perms":     "File Permissions",
    "parser":    "Configuration Hygiene",
}


HOST_ROLES: Dict[str, str] = {
    "auto": "auto-detect from /var/lib/ceph", "admin": "admin / bootstrap node",
    "mon": "monitor / manager node", "osd": "OSD storage node", "mds": "CephFS MDS node",
    "rgw": "RADOS Gateway node", "client": "client / application host",
}


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
