from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List, Optional

from .configuration import CONFIG

_SKIP_DIRS = {"proc", "sys", "dev", "run", "tmp", "usr", "lib", "lib64", "bin", "sbin", "boot", "snap",
              "node_modules", ".git", "__pycache__", "current", "block", "block.db", "block.wal"}


_NAME_RE = re.compile(
    r"(\.keyring$|^keyring$|^fstab$|ceph.*\.conf$|config[-_]?dump|config[-_]?key|osd[-_]?dump|"
    r"pool.*(detail|ls)|auth[-_]?(ls|list|export|dump)|bucket.*acl|acl.*bucket|dashboard|rgw.*\.json$|"
    r"ceph.*\.(json|txt|out)$)", re.I)


def _candidate(p: Path, full: bool) -> bool:
    if _NAME_RE.search(p.name):
        return True
    return full and p.name.lower().endswith((".conf", ".json", ".txt", ".out", ".keyring", ".ini"))


def discover(base: Path, full: bool = False, limit: Optional[int] = None) -> List[Path]:
    """full=True walks the whole tree (directory input); otherwise only well-known Ceph
    locations under base (host scan / --root)."""
    limit = limit or int(CONFIG.get("max_files", 600))
    depth_max = int(CONFIG.get("max_depth", 8))
    found: List[Path] = []
    starts = [base] if full else [base / "etc" / "ceph", base / "var" / "lib" / "ceph", base / "etc" / "fstab",
                                  base / "root" / "ceph", base / "opt" / "ceph"]
    for st in starts:
        try:
            if st.is_file():
                if st not in found:
                    found.append(st)
                continue
            if not st.is_dir():
                continue
        except OSError:
            continue
        base_depth = len(st.parts)
        for dp, dn, fn in os.walk(st, followlinks=False):
            d = Path(dp)
            if len(d.parts) - base_depth >= depth_max:
                dn[:] = []
            dn[:] = sorted(x for x in dn if x not in _SKIP_DIRS and not x.startswith("."))
            for n in sorted(fn):
                p = d / n
                try:
                    if p.is_symlink() or not p.is_file():
                        continue
                except OSError:
                    continue
                if _candidate(p, full or st.name == "ceph"):
                    found.append(p)
                    if len(found) >= limit:
                        return found
    return found
