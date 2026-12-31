from __future__ import annotations

import os
from typing import Any, Dict

from .engine import C, _ALERT_LOG, _CFG, _YARA, _confirm_typed, _get_quarantine, _prompt, _prompt_bool, _prompt_choice, _prompt_float, alert_print, banner, clear, color, err, free_name, new_line, nfo, ok, plain, print_header, progress, row, section, warn, write_private
from .scan import KINDS, as_json, count, scan_folder, scan_page, scan_verdict

SHOWN_ENTROPY = 30

def deep_scan():
    clear(); banner()
    print_header("Deep Scan — Full Directory Analysis")
    print()

    cfg  = _CFG
    path = _prompt("Folder to scan", cfg.watch_path)
    if not os.path.isdir(path):
        err("Directory not found."); return

    ent_t = _prompt_float("Entropy threshold", cfg.entropy_threshold)
    check_ioc = _prompt_bool("Check IOC hashes (slower)?", cfg.ioc_check_enabled)
    use_yara  = _YARA.ready and _prompt_bool("Run YARA rules?", True)
    do_quar   = _prompt_bool("Quarantine flagged files (susp-ext/IOC/YARA)?", False)
    if do_quar:
        if cfg.dry_run:
            warn("Dry-run mode is ON — files will be reported, not moved.")
            do_quar = False
        elif not _confirm_typed("Move flagged files into quarantine (reversible)"):
            do_quar = False

    res = show_scan(path, ent_t, check_ioc, use_yara)
    if do_quar:
        _quarantine_found(res)
    if not res["files"]:
        return
    export = _prompt_choice("Report", ["J=JSON", "H=HTML", "N=No"], "N")
    if export in ("J", "H"):
        name = free_name(cfg.output_dir, "oblivion_scan", ".json" if export == "J" else ".html")
        write_private(name, as_json(res) if export == "J" else scan_page(res))
        ok(f"Report saved: {name}")

def show_scan(path: str, ent_t: float, check_ioc: bool, use_yara: bool) -> Dict[str, Any]:
    """Scan and print"""
    path = os.path.abspath(path)
    nfo(f"Scanning: {plain(path)}")
    nfo(f"Entropy threshold: {ent_t}  |  IOC check: {check_ioc}  |  YARA: {use_yara}")
    print()
    tags = {"ext": ("[EXT]", C.RED + C.BOLD, "critical"), "note": ("[NOTE]", C.MAGENTA + C.BOLD, "critical"),
            "ioc": ("[IOC]", C.RED + C.BOLD, "critical"), "yara": ("[YARA]", C.RED + C.BOLD, "critical"),
            "entropy": ("[ENT]", C.ORANGE, "elevated")}
    seen = {"entropy": 0}

    def found(kind: str, fp: str, detail: str) -> None:
        tag, clr, level = tags[kind]
        _ALERT_LOG.add(level, f"{tag} {fp}  {detail}", skip_rate=True)
        if kind == "entropy":
            seen["entropy"] += 1
            if seen["entropy"] > SHOWN_ENTROPY:
                return
        print(new_line() + "  " + color(tag, clr) + "  " + color(plain(fp), C.WHITE) + color(f"  [{plain(detail)}]", C.DIM))

    res = scan_folder(path, ent_t, check_ioc, use_yara, found,
                      lambda n: progress(f"Scanned {n} files…") if n % 100 == 0 else None)
    print(new_line())
    if seen["entropy"] > SHOWN_ENTROPY:
        nfo(f"{seen['entropy'] - SHOWN_ENTROPY} more [ENT] files are in the threat log and in the report.")
    section("Scan Summary")
    row("Total files", res["files"])
    row("Entropy checked", res["entropy_checked"])
    for kind, name in KINDS.items():
        if kind != "yara" or use_yara:
            n = count(res, kind)
            row(name, n, val_color=(tags[kind][1] if n else C.GREEN))
    for name, value in (("Accepted", len(res["accepted"])), ("Excluded by settings", res["excluded"]),
                        (f"Above {_CFG.max_hash_mb} MB, no hash", res["too_large"]), ("Rules failed", len(res["rules_failed"])),
                        ("Not readable", len(res["unread"]))):
        if value:
            row(name, value, val_color=C.YELLOW)
    print()
    if res["indicators"]:
        alert_print(scan_verdict(res))
    elif not res["files"] or res["unread"] or res["entropy_only"]:
        warn(scan_verdict(res))
    else:
        ok(scan_verdict(res))
    return res

def _quarantine_found(res: Dict[str, Any]) -> None:
    quarantine, moved = _get_quarantine(), 0
    for f in res["findings"]:
        why = [f"{h['kind']}:{h['detail']}" for h in f["hits"] if h["kind"] in ("ext", "ioc", "yara")]
        if not why:
            continue
        refused = quarantine.check_safe(f["file"])
        if refused:
            warn(f"Not moved: {plain(f['file'])} ({refused})")
        elif quarantine.quarantine(f["file"], reason=", ".join(why)):
            moved += 1
        else:
            warn(f"Not moved: {plain(f['file'])} (see the threat log)")
    row("Quarantined", moved, val_color=C.YELLOW if moved else C.GREEN)
