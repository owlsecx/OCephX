from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from . import __version__
from .ansi import C
from .cluster import Cluster
from .discovery import discover
from .findings import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .paths import Ctx
from .rules import finding
from .summary import _CHECKS, cluster_summary
from .ui import stamp

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"


_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}


def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)


def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}


def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


def _safe_run(ff: List[Dict[str, Any]], fn: Any, c: "Cluster") -> None:
    try:
        ff.extend(fn(c))
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OCP-148", title="Internal check error", file=c.label, severity="info",
                          evidence=fn.__name__ + ": " + type(e).__name__ + ": " + str(e)))


def audit_cluster(c: Cluster) -> Dict[str, Any]:
    t0 = time.time()
    c.detect_role()
    ff: List[Dict[str, Any]] = []
    for disp, e in c.read_errors:
        ff.append(finding("OCP-149", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    if c.paths:
        for fn in _CHECKS:
            _safe_run(ff, fn, c)
        try:
            summary = cluster_summary(c)
        except Exception as e:
            ff.append(finding("OCP-148", file=c.label, evidence=type(e).__name__ + ": " + str(e)))
        kinds: Dict[str, int] = {}
        for k in c.kinds.values():
            kinds[k] = kinds.get(k, 0) + 1
        ff.append(finding("OCP-147", file=c.label, evidence="role=" + c.role + ", " + ", ".join(
            k + "×" + str(v) for k, v in sorted(kinds.items()))))
    ff = sort_findings(dedupe(ff))
    return {
        "target": c.label, "path": str(c.paths[0].parent) if c.paths else c.label,
        "kind": "ceph", "role": summary.get("role", "Ceph"), "summary": summary, "findings": ff,
        "files": [c.ctx.display(p) + " (" + c.kinds.get(c.ctx.display(p), "?") + ")" for p in c.paths],
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }


def build_cluster(inputs: List[Path], ctx: Ctx, label: str, role: str = "auto",
                  discover_root: bool = False) -> Cluster:
    """Merge every input (files, directories, and optionally a --root / host scan) into one Cluster."""
    c = Cluster(ctx, label, role)
    files: List[Path] = []
    for p in inputs:
        if p.is_dir():
            files.extend(discover(p, full=True))
        elif p.is_file():
            files.append(p)
    if discover_root:
        files.extend(discover(ctx.root if ctx.root else Path("/")))
    seen: Set[str] = set()
    for p in files:
        try:
            k = str(p.resolve())
        except OSError:
            k = str(p)
        if k in seen:
            continue
        seen.add(k)
        c.add(p)
    return c


def audit_targets(groups: List[Cluster]) -> Dict[str, Any]:
    reports = [audit_cluster(c) for c in groups]
    allf = [f for r in reports for f in r["findings"]]
    roots = [str(c.ctx.root) for c in groups if c.ctx.root]
    return {"tool": "OCephX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": roots[0] if roots else None, "reports": reports,
            "overall": compute_score(allf)}


def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out


def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
