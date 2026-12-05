from __future__ import annotations

from . import engine

from . import engine

import os
from pathlib import Path
from typing import Dict, Optional

from .engine import C, _confirm_typed, _prompt, _prompt_bool, _prompt_choice, banner, clear, color, err, human_size, nfo, ok, print_header, section, warn
from .engine import _CFG
from .engine import _get_quarantine

def module_quarantine():
    clear(); banner()
    print_header("Quarantine Manager",
                 _CFG.quarantine_dir)
    print()

    q       = _get_quarantine()
    entries = q.all()

    if not entries:
        nfo("Quarantine is empty."); return

    section(f"Quarantined Files  ({len(entries)} total)")
    for i, e in enumerate(entries):
        size_str = human_size(e.get("size", 0))
        present  = os.path.isfile(e.get("quarantine", ""))
        print("  " + color(f"[{i:3d}]", C.YELLOW) + "  " +
              color(Path(e["original"]).name[:38].ljust(40), C.WHITE if present else C.RED) +
              color(size_str.rjust(10), C.DIM) +
              color(f"  {e.get('ts','?')}", C.DIM))
        print("  " + color("│", C.DIM) + "      " +
              color(f"from={e['original'][:56]}", C.DIM))
        print("  " + color("│", C.DIM) + "      " +
              color(f"reason={e.get('reason','?')}  "
                    f"sha256={str(e.get('sha256','?'))[:16]}…"
                    + ("" if present else "  [FILE MISSING]"), C.DIM))

    print()
    action = _prompt_choice("Action", ["R=Restore", "D=Delete", "A=Delete-all", "N=Cancel"], "N")

    def _pick(prompt: str) -> Optional[Dict]:
        raw = _prompt(prompt)
        try:
            idx = int(raw)
            if 0 <= idx < len(entries):
                return entries[idx]
        except ValueError:
            pass
        err("Invalid index.")
        return None

    if action == "R":
        e = _pick("File index to restore")
        if e and _prompt_bool(f"Restore {e['original']}?", True):
            ok_flag, msg = q.restore(e["id"])
            if ok_flag:
                ok(f"Restored to: {msg}")
                if msg != e["original"]:
                    warn("Original path was occupied — restored alongside it.")
            else:
                err(f"Restore failed: {msg}")

    elif action == "D":
        e = _pick("File index to permanently delete")
        if e and _confirm_typed(f"PERMANENTLY delete {Path(e['original']).name}", "DELETE"):
            if q.delete(e["id"]):
                ok("File permanently deleted.")
            else:
                err("Delete failed.")

    elif action == "A":
        if _confirm_typed(f"PERMANENTLY delete ALL {len(entries)} quarantined files",
                          "DELETE ALL"):
            count = sum(1 for e in entries if q.delete(e["id"]))
            ok(f"Deleted {count} file(s).")
