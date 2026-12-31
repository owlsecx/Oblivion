from __future__ import annotations

from .engine import now_str
from .scan import verify_page
from .scan import as_json
from .engine import write_private
from .engine import free_name
from .engine import new_line
from .engine import progress
from .engine import plain
from typing import Any, Dict, Optional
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
        make_baseline(scan_path)

    elif action == "V":
        if im.baseline_count() == 0:
            warn("No baseline exists — create one first."); return
        scan_path = _prompt("Path to verify", _CFG.watch_path)
        if not os.path.isdir(scan_path):
            err("Directory not found."); return
        res = show_verify(scan_path)
        if res and any(res["changes"].values()):
            export = _prompt_choice("Report", ["J=JSON", "H=HTML", "N=No"], "N")
            if export in ("J", "H"):
                name = free_name(_CFG.output_dir, "oblivion_verify", ".json" if export == "J" else ".html")
                write_private(name, as_json(res) if export == "J" else verify_page(res))
                ok(f"Report saved: {name}")

    elif action == "L":
        section("Baseline Stats")
        nfo(f"Total entries: {im.baseline_count()}")
        nfo(f"Stored at: {BASELINE_FILE}")
        files = im.paths()
        for fp in files[:20]:
            print("  " + color("│", C.YELLOW) + "  " + color(plain(fp), C.DIM))
        if len(files) > 20:
            nfo(f"... and {len(files) - 20} more.")

    elif action == "X":
        if _prompt_bool("Clear entire baseline?", False):
            im.clear_baseline()
            ok("Baseline cleared.")

def make_baseline(path: str) -> int:
    im, path = _INTEGRITY, os.path.abspath(path)
    nfo(f"Creating baseline for: {plain(path)}")
    count = im.create_baseline(path, progress_cb=lambda n: progress(f"Hashed {n} files…"))
    print(new_line())
    ok(f"Baseline created — {count} files recorded.")
    if im.left_out:
        nfo(f"{im.left_out} file(s) left out: logs, locks and temporary files change all the time.")
    if im.unread:
        warn(f"{len(im.unread)} place(s) could not be read and are not in it, e.g. {plain(im.unread[0])}")
    _ALERT_LOG.add("info", f"Integrity baseline created: {count} files in {path}")
    return count

def show_verify(path: str) -> Optional[Dict[str, Any]]:
    """None if there is nothing to compare with"""
    im, path = _INTEGRITY, os.path.abspath(path)
    if not im.covers(path):
        warn(f"The baseline holds nothing of {plain(path)} — create it first.")
        return None
    nfo(f"Verifying: {plain(path)}")
    diff = im.verify(path, progress_cb=lambda n: progress(f"Checked {n} files…"))
    print(new_line())
    section("Verification Results")
    row("Compared", im.compared)
    tint = {"modified": C.RED, "added": C.ORANGE}
    for cat, files in diff.items():
        row(cat.capitalize(), len(files), val_color=tint.get(cat, C.YELLOW) if files else C.GREEN)
    if im.left_out:
        row("Left out by extension", im.left_out)
    print()
    changes = sum(len(diff[k]) for k in ("modified", "added", "missing"))
    if changes:
        alert_print(f"{changes} change(s) detected!")
        _ALERT_LOG.add("critical" if diff["modified"] else "elevated",
                       f"Integrity check: modified={len(diff['modified'])} added={len(diff['added'])} missing={len(diff['missing'])}")
    elif diff["unreadable"]:
        warn("No change found, but not everything could be read.")
    else:
        ok("Integrity verified — no changes detected.")
    for cat, files in diff.items():
        if files:
            section(cat.upper())
            for fp in files[:20]:
                print("  " + color("│", C.YELLOW) + "  " + color(plain(fp), tint.get(cat, C.YELLOW)))
            if len(files) > 20:
                nfo(f"... and {len(files) - 20} more, all of them are in a report.")
    return {"folder": path, "time": now_str(), "compared": im.compared, "left_out": im.left_out, "changes": diff}
