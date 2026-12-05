from __future__ import annotations

import sys
import time

from . import ansi as ui
from . import __website__
from .ansi import C, clear, color, pause, terminal_width
from .modules import module_about, module_audit_config, module_audit_keyrings, module_audit_root, module_category_view, module_demo, module_explain, module_hardening_template, module_key_inspector, module_rules, module_scan_local, module_settings
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Configuration",  "ceph.conf / config dump / pool dumps"),
    ("2",  C.GREEN,   "Audit Keyrings & Caps", "*.keyring / ceph auth ls / export"),
    ("3",  C.GREEN,   "Audit Offline Root",   "node image: /etc/ceph, /var/lib/ceph"),
    ("4",  C.GREEN,   "Scan This Host",       "read-only local discovery"),
    ("5",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("6",  C.CYAN,    "cephx Key Inspector",  "validate / generate a cephx key"),
    ("7",  C.MAGENTA, "Hardened Templates",   "ceph.conf · dashboard · caps"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened node"),
    ("S",  C.YELLOW,  "Settings",             "role, thresholds, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]


_DISPATCH = {
    "1": module_audit_config,
    "2": module_audit_keyrings,
    "3": module_audit_root,
    "4": module_scan_local,
    "5": module_category_view,
    "6": module_key_inspector,
    "7": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "S": module_settings,
    "A": module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<21}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
