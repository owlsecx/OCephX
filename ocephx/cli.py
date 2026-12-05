from __future__ import annotations

from .ansi import set_no_color

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, __website__
from .audit import audit_targets, build_cluster, filter_min, worst_severity
from .configuration import CONFIG
from .demo import explain_rule, run_demo
from .findings import HOST_ROLES, SEVERITIES, sev_at_least
from .hardened_templates import template_text
from .paths import Ctx
from .rendering import EXPORTERS, _md_esc, render_result
from .rules import RULES

_EPILOG = """examples:
  OCephX /etc/ceph/ceph.conf                           audit ceph.conf
  OCephX /etc/ceph config-dump.txt osd-dump.json       merge several inputs into one cluster view
  OCephX --root /mnt/node-image                        audit an offline node (role auto-detected)
  OCephX --scan --role osd                             scan this host, treat it as an OSD node
  OCephX --root /mnt/img --sarif -o ocephx.sarif --min-severity medium --fail-on high
  OCephX --list-rules --format md
  OCephX --explain OCP-009
  OCephX --template conf > ceph-hardened.conf
  OCephX --demo                                        self-test (exit 3 if a detection is missed)

inputs understood: ceph.conf · *.keyring · `ceph auth ls|export` (text/JSON) · `ceph config dump`
(text/JSON) · `ceph config-key dump` · `ceph osd pool ls detail` · `ceph osd dump -f json` ·
bucket ACL JSON (s3api get-bucket-acl / radosgw-admin policy) · /etc/fstab · dashboard password files

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(11) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    L.append("")
    L.append(str(len(rules)) + " rules")
    return "\n".join(L)


def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and
                        not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p if (p.is_file() or p.is_dir()) else None


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OCephX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OCephX — offline, read-only Ceph storage cluster configuration auditor")
    parser.add_argument("inputs", nargs="*", metavar="FILE/DIR",
                        help="ceph.conf, keyrings, auth / config / pool exports, ACL JSON, fstab or directories")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover /etc/ceph, /var/lib/ceph, /etc/fstab inside it")
    parser.add_argument("--scan", action="store_true", help="discover Ceph files on this host (or under --root)")
    parser.add_argument("--role", choices=list(HOST_ROLES),
                        help="host role for client.admin / bootstrap key placement checks (default auto)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file permission checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OCP-009)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all", "conf", "dashboard", "caps"],
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OCephX {__version__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    inputs: List[Path] = []
    for c in args.inputs:
        p = _resolve_input(ctx, c)
        if p is None:
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
        inputs.append(p)
    scan = bool(args.root or args.scan)
    if not inputs and not scan:
        parser.print_help()
        return 0
    label = args.root or (" + ".join(args.inputs) if args.inputs else "localhost")
    cl = build_cluster(inputs, ctx, label, args.role or CONFIG.get("host_role", "auto"), discover_root=scan)
    if not cl.paths:
        print("[!] no Ceph configuration, keyring or export recognised", file=sys.stderr)
        for d, e in cl.read_errors:
            print(f"[!] {d}: {e}", file=sys.stderr)
        return 0 if scan else 1
    result = audit_targets([cl])
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
