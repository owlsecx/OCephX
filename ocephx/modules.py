from __future__ import annotations

import base64
import binascii
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __author__, __license__, __version__, __website__
from .ansi import C, color
from .audit import audit_targets, build_cluster, filter_min
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo import explain_rule, make_cephx_key, run_demo
from .findings import CATEGORIES, HOST_ROLES, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES
from .paths import Ctx
from .rendering import render_findings, render_result, top_actions
from .rules import RULES
from .save import _safe_name, offer_clipboard, offer_export, offer_save
from .ui import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn
from .values import cephx_key_ok, mask_secret

_LAST: Dict[str, Any] = {}


def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = True) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p


def _run_and_show(inputs: List[Path], ctx: Ctx, label: str, discover_root: bool = False) -> None:
    role = CONFIG.get("host_role", "auto")
    c = spinner_run(lambda: build_cluster(inputs, ctx, label, role, discover_root), "loading")
    if not c.paths:
        warn("No Ceph configuration, keyring or export recognised.")
        for d, e in c.read_errors:
            err(d + ": " + e)
        return
    for i, p in enumerate(c.paths, 1):
        print(progress_bar(i, len(c.paths), label=(c.kinds.get(ctx.display(p), "?") + " " +
                                                   ctx.display(p))[-44:]), end="\r")
    print()
    for p in c.paths:
        ok(c.kinds.get(ctx.display(p), "?").ljust(10) + " " + ctx.display(p))
    res = spinner_run(lambda: audit_targets([c]), "auditing")
    _show_result(res, _safe_name(label))


def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)


def module_audit_config() -> None:
    print_header("Audit Ceph configuration")
    hint("ceph.conf, `ceph config dump` (text/JSON), config-key dump, pool / osd dumps, bucket ACL JSON,")
    hint("or a directory holding any of them — everything is merged into one cluster view.")
    p = _ask_path("Path to file or directory")
    if p:
        _run_and_show([p], Ctx(None), str(p))


def module_audit_keyrings() -> None:
    print_header("Audit keyrings & cephx capabilities")
    hint("*.keyring files, `ceph auth ls` / `ceph auth export` output (text or JSON), or /etc/ceph.")
    p = _ask_path("Path to keyring, auth export or directory")
    if p:
        _run_and_show([p], Ctx(None), str(p))


def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted node image or backup: /etc/ceph, /var/lib/ceph and /etc/fstab are examined.")
    hint("The host role (mon / osd / mds / rgw / client) is detected from /var/lib/ceph.")
    p = _ask_path("Root directory", must_dir=True)
    if p:
        _run_and_show([], Ctx(str(p)), str(p), discover_root=True)


def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Reads /etc/ceph, /var/lib/ceph and /etc/fstab. Read-only, no network, no ceph CLI calls.")
    _run_and_show([], Ctx(None), "localhost", discover_root=True)


def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])


def module_key_inspector() -> None:
    print_header("cephx key inspector")
    hint("Validates a cephx secret offline (AQ…== format). The key is never stored or printed in full.")
    k = ask("cephx key (leave empty to skip)")
    if k:
        try:
            raw = base64.b64decode(k.strip(), validate=True)
        except (binascii.Error, ValueError):
            raw = b""
        if cephx_key_ok(k):
            created = int.from_bytes(raw[2:6], "little")
            ts = datetime.fromtimestamp(created).strftime("%Y-%m-%d %H:%M:%S") if created else "?"
            ok("Valid cephx AES key " + mask_secret(k) + " — created " + ts)
            if created and time.time() - created > 365 * 86400:
                warn("Key is older than one year — consider `ceph auth rotate`.")
        else:
            err("Malformed cephx key " + mask_secret(k) + " (" + str(len(raw)) + " bytes decoded, expected 28)")
    if confirm("Generate a fresh cephx key (for `ceph auth import`)?", False):
        ok("New key: " + make_cephx_key())


def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["category"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")


def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OCP-009 or 9)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))


def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))


def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    opts = {"1": "ceph.conf (cephx, msgr2 secure, pools, RGW TLS, dashboard)",
            "2": "Dashboard / mgr hardening commands", "3": "Least-privilege cephx caps"}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = {"1": "conf", "2": "dashboard", "3": "caps"}[ch]
    fname, text = HARDENED_TEMPLATES[key]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            if k == "host_role":
                for rk, rv in HOST_ROLES.items():
                    hint(rk.ljust(7) + " " + rv)
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 1000000:
                        raise ValueError("value must be 1–1000000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                elif k == "host_role":
                    if v not in HOST_ROLES:
                        raise ValueError("one of " + ", ".join(HOST_ROLES))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OCephX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print("  │ grade A+ ≥95 · A ≥85 · B ≥75 · C ≥60 · D ≥45 · E ≥30 · F — any critical caps the grade at E")
    print()
    hint("Offline by design: files are only read — never modified; no network, no ceph CLI execution.")
    hint("Scope: Ceph only (MON/OSD/MDS/MGR/RGW/CephFS). MinIO is covered by OMinioX.")
    hint("cephx keys, passwords and SSE / STS keys are always masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
