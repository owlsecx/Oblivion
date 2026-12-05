from __future__ import annotations

from . import engine

from . import engine

import os

from .engine import _ALERT_LOG
from .engine import BASELINE_FILE, C, _prompt, _prompt_bool, _prompt_choice, alert_print, banner, clear, color, err, nfo, ok, print_header, row, section, warn
from .engine import _CFG
from .integrity_baseline import _INTEGRITY

def integrity_check():
    clear(); banner()
    print_header("Integrity Monitor — SHA-256 File Baseline")
    print()

    im = _INTEGRITY
    nfo(f"Baseline entries: {color(str(im.baseline_count()), C.CYAN)}")
    print()

    action = _prompt_choice("Action",
        ["C=Create-baseline", "V=Verify", "L=List-baseline", "X=Clear", "N=Cancel"],
        "N")

    if action == "C":
        scan_path = _prompt("Path to baseline", _CFG.watch_path)
        if not os.path.isdir(scan_path):
            err("Directory not found."); return
        nfo(f"Creating baseline for: {scan_path}")
        nfo("This may take a while…")
        last_n = [0]
        def prog(n):
            if n != last_n[0]:
                print(f"\r  {color('[*]', C.CYAN)}  Hashed {n} files…",
                      end="", flush=True)
                last_n[0] = n
        count = im.create_baseline(scan_path, progress_cb=prog)
        print()
        ok(f"Baseline created — {count} files recorded.")
        _ALERT_LOG.add("info", f"Integrity baseline created: {count} files in {scan_path}")

    elif action == "V":
        if im.baseline_count() == 0:
            warn("No baseline exists — create one first."); return
        scan_path = _prompt("Path to verify", _CFG.watch_path)
        if not os.path.isdir(scan_path):
            err("Directory not found."); return
        nfo(f"Verifying: {scan_path}")
        last_n = [0]
        def prog2(n):
            if n != last_n[0]:
                print(f"\r  {color('[*]', C.CYAN)}  Checked {n} files…",
                      end="", flush=True)
                last_n[0] = n
        diff = im.verify(scan_path, progress_cb=prog2)
        print()
        section("Verification Results")
        for cat, files in diff.items():
            lc = C.RED if cat == "modified" else C.ORANGE if cat == "added" else C.YELLOW
            row(cat.capitalize(), len(files), val_color=lc if files else C.GREEN)
        print()
        total_changes = sum(len(v) for v in diff.values())
        if total_changes == 0:
            ok("Integrity verified — no changes detected.")
        else:
            alert_print(f"{total_changes} change(s) detected!")
            _ALERT_LOG.add("critical" if diff["modified"] else "elevated",
                f"Integrity check: modified={len(diff['modified'])} "
                f"added={len(diff['added'])} missing={len(diff['missing'])}")
            if _prompt_bool("Show changed files?", True):
                for cat, files in diff.items():
                    if files:
                        section(cat.upper())
                        for fp in files[:20]:
                            lc = (C.RED if cat == "modified"
                                  else C.ORANGE if cat == "added"
                                  else C.YELLOW)
                            print("  " + color("│", C.YELLOW) + "  " +
                                  color(fp[:68], lc))
                        if len(files) > 20:
                            nfo(f"... and {len(files)-20} more.")

    elif action == "L":
        section("Baseline Stats")
        nfo(f"Total entries: {im.baseline_count()}")
        nfo(f"Stored at: {BASELINE_FILE}")

    elif action == "X":
        if _prompt_bool("Clear entire baseline?", False):
            im.clear_baseline()
            ok("Baseline cleared.")
