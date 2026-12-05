from __future__ import annotations

from . import engine

from . import engine

from collections import Counter

from .engine import _ALERT_LOG
from .engine import C, LOG_FILE, _prompt, _prompt_bool, _prompt_choice, banner, clear, color, err, nfo, ok, print_header, section, warn
from .engine import _CFG

def threat_log():
    clear(); banner()
    print_header("Threat Log — Alert History")
    print()

    entries = _ALERT_LOG.all()
    if not entries:
        warn("Session log is empty — run a scan or guard first.")
        nfo(f"Persistent log file: {LOG_FILE}")
        return

    # Filter UI
    section("Filter Options")
    filter_lvl = _prompt("Filter by level (critical/elevated/warn/all)", "all").lower()

    if filter_lvl not in ("all", "critical", "elevated", "warn", "info", "ok", "dim"):
        warn(f"Unknown level '{filter_lvl}' — showing all.")
        filter_lvl = "all"
    filtered = [e for e in entries
                if filter_lvl == "all" or e.get("level") == filter_lvl]

    section(f"Log Entries  ({len(filtered)} of {len(entries)} total — last 50 shown)")
    level_colors = {
        "ok":       C.GREEN,
        "info":     C.CYAN,
        "warn":     C.YELLOW,
        "elevated": C.ORANGE,
        "critical": C.RED + C.BOLD,
        "dim":      C.DIM,
    }
    for e in filtered[-50:]:
        lv = e.get("level", "info")
        lc = level_colors.get(lv, C.DIM)
        print("  " + color(f"[{e['ts']}]", C.DIM) + "  " +
              color(e["msg"][:96], lc))

    if len(filtered) > 50:
        nfo(f"(Showing last 50 of {len(filtered)} matching entries)")

    # Stats
    print()
    section("Level Summary")
    ctr = Counter(e.get("level","info") for e in entries)
    for lvl, cnt in sorted(ctr.items(), key=lambda x: -x[1]):
        lc = level_colors.get(lvl, C.DIM)
        bar = "█" * min(cnt, 40)
        print("  " + color("│", C.YELLOW) + "  " +
              color(lvl.rjust(10), lc) + "  " +
              color(bar, lc) + color(f"  {cnt}", C.WHITE))

    print()
    export = _prompt_choice("Export", ["J=JSON", "H=HTML", "N=No"], "N")
    try:
        if export == "J":
            ok(f"JSON saved: {_ALERT_LOG.save_json(_CFG.output_dir)}")
        elif export == "H":
            ok(f"HTML report saved: {_ALERT_LOG.save_html(_CFG.output_dir)}")
    except OSError as exc:
        err(f"Export failed: {exc}")

    if _prompt_bool("Clear log?", False):
        _ALERT_LOG.clear()
        ok("Log cleared.")
