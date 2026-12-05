from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from . import __version__, __website__
from .ansi import C, color
from .audit import grade_color
from .findings import CATEGORIES, SEVERITIES, _SARIF_LEVEL, _SEV_COLOR, _SEV_RANK, sev_label
from .rules import RULES
from .ui import ok, print_header, section, table

def score_bar(score: int, width: int = 24) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    clr = C.GREEN if score >= 75 else (C.YELLOW if score >= 45 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)


def render_summary(rep: Dict[str, Any]) -> None:
    s = rep.get("summary") or {}
    if not s:
        return
    section("Effective configuration — " + str(s.get("role", rep.get("role", "?"))))
    for k, v in s.items():
        if k == "role":
            continue
        vs = str(v)[:80]
        print("  │ " + color(str(k).ljust(18), C.DIM) + color(vs, C.ORANGE if any(w in vs for w in ('disabled', 'plaintext', 'allow', '0.0.0.0', 'http://', 'inline')) else C.WHITE))


def render_findings(rep: Dict[str, Any], verbose: bool = True,
                    categories: Optional[List[str]] = None) -> None:
    ff = [f for f in rep["findings"] if not categories or f["category"] in categories]
    if not ff:
        ok("No findings in scope.")
        return
    cur = None
    for f in sorted(ff, key=lambda x: (list(CATEGORIES).index(x["category"])
                                       if x["category"] in CATEGORIES else 99,
                                       -_SEV_RANK.get(x["severity"], 0))):
        if f["category"] != cur:
            cur = f["category"]
            section(CATEGORIES.get(cur, cur))
        loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
        print("  │ " + sev_label(f["severity"]) + " " + color(f["rule"], C.DIM) + "  " +
              color(f["title"], C.WHITE + C.BOLD))
        if f["evidence"]:
            print("  │      " + color("evidence: ", C.DIM) + color(f["evidence"], C.CYAN))
        if loc:
            print("  │      " + color("location: ", C.DIM) + color(loc, C.DIM))
        if verbose and f["severity"] not in ("info", "pass"):
            refs = " ".join(x for x in (f["cwe"], ("ATT&CK " + f["mitre"]) if f["mitre"] else "")
                            if x)
            if refs:
                print("  │      " + color("refs:     ", C.DIM) + color(refs, C.MAGENTA))
            if f["fix"] and f["fix"] != "—":
                print("  │      " + color("fix:      ", C.DIM) + color(f["fix"], C.GREEN))


def render_score(sc: Dict[str, Any], label: str = "Score") -> None:
    g = sc["grade"]
    print()
    print("  " + color(label.ljust(10), C.BOLD) + score_bar(sc["score"]) + "  " +
          color(str(sc["score"]).rjust(3) + "/100", C.WHITE) + "   grade " +
          color(g, grade_color(g) + C.BOLD))
    cnt = sc["counts"]
    parts = []
    for s in SEVERITIES[:5]:
        if cnt.get(s):
            parts.append(color(str(cnt[s]) + " " + s, _SEV_COLOR[s]))
    print("  " + " " * 10 + (" · ".join(parts) if parts else color("no issues", C.GREEN)))


def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    print_header("OCephX — " + rep["target"])
    render_summary(rep)
    render_findings(rep, verbose=verbose)
    render_score(rep["score"])


def render_result(result: Dict[str, Any], verbose: bool = True) -> None:
    for r in result["reports"]:
        render_report(r, verbose)
    if len(result["reports"]) > 1:
        print_header("Overall")
        rows = []
        for r in result["reports"]:
            sc = r["score"]
            rows.append([r["target"], str(r.get("role", "-"))[:22],
                         color(sc["grade"], grade_color(sc["grade"])),
                         str(sc["score"]), str(sc["counts"]["critical"]),
                         str(sc["counts"]["high"]), str(sc["counts"]["medium"])])
        table(["Target", "Role", "Grade", "Score", "Crit", "High", "Med"], rows, max_col=50)
        render_score(result["overall"], "Overall")
    print()


def top_actions(result: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen: Set[str] = set()
    out = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["severity"] in ("info", "pass") or f["rule"] in seen:
                continue
            seen.add(f["rule"])
            out.append(f)
    return sorted(out, key=lambda f: -_SEV_RANK.get(f["severity"], 0))[:n]


def _summary_line(r: Dict[str, Any]) -> str:
    s = r.get("summary") or {}
    return "  " + "  ".join(str(k) + "=" + str(v) for k, v in s.items() if k != "role")


def report_to_txt(result: Dict[str, Any]) -> str:
    L: List[str] = []
    L.append("OCephX " + __version__ + " — Ceph storage cluster configuration audit")
    L.append("Generated: " + result["generated"] + "   Website: " + __website__)
    if result.get("root"):
        L.append("Root     : " + result["root"])
    L.append("=" * 78)
    for r in result["reports"]:
        sc = r["score"]
        L.append("")
        L.append("TARGET: " + r["target"] + "   role=" + str(r.get("role")) +
                 "   score=" + str(sc["score"]) + "/100 grade=" + sc["grade"])
        L.append("-" * 78)
        if r.get("summary"):
            L.append(_summary_line(r))
        for f in r["findings"]:
            loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
            L.append("  [" + f["severity"].upper() + "] " + f["rule"] + " " + f["title"])
            if f["evidence"]:
                L.append("      evidence : " + f["evidence"])
            if loc:
                L.append("      location : " + loc)
            if f["cwe"] or f["mitre"]:
                L.append("      refs     : " + " ".join(x for x in (f["cwe"], f["mitre"]) if x))
            if f["fix"] and f["severity"] not in ("info", "pass"):
                L.append("      fix      : " + f["fix"])
    ov = result["overall"]
    L.append("")
    L.append("=" * 78)
    L.append("OVERALL: " + str(ov["score"]) + "/100 grade " + ov["grade"] + "  " +
             ", ".join(k + "=" + str(v) for k, v in ov["counts"].items() if v))
    return "\n".join(L) + "\n"


def _md_esc(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def report_to_md(result: Dict[str, Any]) -> str:
    L: List[str] = ["# OCephX audit report", ""]
    L.append("*Generated " + result["generated"] + " by OCephX " + __version__ +
             " — " + __website__ + "*")
    L.append("")
    ov = result["overall"]
    L.append("**Overall:** " + str(ov["score"]) + "/100 — grade **" + ov["grade"] + "**")
    L.append("")
    L.append("| Severity | Count |")
    L.append("|---|---|")
    for s in SEVERITIES[:5]:
        L.append("| " + s + " | " + str(ov["counts"].get(s, 0)) + " |")
    for r in result["reports"]:
        sc = r["score"]
        L.append("")
        L.append("## " + _md_esc(r["target"]))
        L.append("")
        L.append("Role: `" + str(r.get("role")) + "` · Score: **" + str(sc["score"]) +
                 "** · Grade: **" + sc["grade"] + "**")
        s = r.get("summary") or {}
        if s:
            L.append("")
            L.append("| Setting | Value |")
            L.append("|---|---|")
            for k, v in s.items():
                if k != "role":
                    L.append("| " + _md_esc(k) + " | `" + _md_esc(v) + "` |")
        L.append("")
        L.append("| Sev | Rule | Finding | Evidence | Location | CWE | ATT&CK |")
        L.append("|---|---|---|---|---|---|---|")
        for f in r["findings"]:
            loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
            L.append("| " + f["severity"] + " | " + f["rule"] + " | " + _md_esc(f["title"]) +
                     " | " + _md_esc(f["evidence"]) + " | " + _md_esc(loc) + " | " +
                     f["cwe"] + " | " + f["mitre"] + " |")
        fixes = [f for f in r["findings"] if f["severity"] not in ("info", "pass")]
        if fixes:
            L.append("")
            L.append("### Remediation")
            L.append("")
            done: Set[str] = set()
            for f in fixes:
                if f["rule"] in done:
                    continue
                done.add(f["rule"])
                L.append("- **" + f["rule"] + " " + _md_esc(f["title"]) + "** — " + _md_esc(f["fix"]))
    return "\n".join(L) + "\n"


def report_to_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, default=str)


def report_to_csv(result: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["target", "role", "rule", "severity", "category", "title", "evidence", "file",
                "line", "cwe", "mitre", "remediation"])
    for r in result["reports"]:
        for f in r["findings"]:
            w.writerow([r["target"], r.get("role", ""), f["rule"], f["severity"], f["category"],
                        f["title"], f["evidence"], f["file"], f["line"], f["cwe"], f["mitre"], f["fix"]])
    return buf.getvalue()


def report_to_sarif(result: Dict[str, Any]) -> str:
    used: List[str] = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["rule"] not in used:
                used.append(f["rule"])
    rules = []
    for rid in used:
        m = RULES.get(rid, {})
        tags = [t for t in (m.get("cwe", ""), ("attack/" + m["mitre"]) if m.get("mitre") else "",
                            m.get("category", ""), "ceph") if t]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", m.get("title", rid).title())[:60],
            "shortDescription": {"text": m.get("title", rid)},
            "fullDescription": {"text": m.get("description", "")},
            "help": {"text": m.get("remediation", "")},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(m.get("severity", "info"), "note")},
            "properties": {"tags": tags, "security-severity": str(
                {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0}.get(
                    m.get("severity", ""), 0.0))},
        })
    results = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["severity"] == "pass":
                continue
            loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {
                "uri": (f["file"] or r["target"]).lstrip("/")}}}
            if f["line"]:
                loc["physicalLocation"]["region"] = {"startLine": f["line"]}
            results.append({
                "ruleId": f["rule"], "ruleIndex": used.index(f["rule"]),
                "level": _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["title"] + (" — " + f["evidence"] if f["evidence"] else "")},
                "locations": [loc],
                "properties": {"severity": f["severity"], "cwe": f["cwe"], "mitre": f["mitre"]},
            })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "OCephX", "version": __version__,
                                      "informationUri": "https://" + __website__,
                                      "rules": rules}},
                  "results": results}],
    }
    return json.dumps(doc, indent=2)


EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
    "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
}
