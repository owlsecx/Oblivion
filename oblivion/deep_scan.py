from __future__ import annotations

from . import engine

from . import engine

import os
from typing import List, Set, Tuple

from .engine import _ALERT_LOG
from .engine import C, _confirm_typed, _prompt, _prompt_bool, _prompt_float, alert_print, banner, clear, color, err, nfo, ok, print_header, row, section, warn
from .engine import _CFG
from .engine import NOISY_EXT, SUSPICIOUS_EXT
from .engine import file_entropy_suspicious, file_sha256, get_ext
from .engine import _IOC_DB, _YARA
from .engine import _get_quarantine

def deep_scan():
    clear(); banner()
    print_header("Deep Scan — Full Directory Analysis")
    print()

    cfg  = _CFG
    path = _prompt("Folder to scan", cfg.watch_path)
    if not os.path.isdir(path):
        err("Directory not found."); return

    path  = os.path.abspath(path)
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

    nfo(f"Scanning: {path}")
    nfo(f"Entropy threshold: {ent_t}  |  IOC check: {check_ioc}  |  YARA: {use_yara}")
    nfo("This may take a while on large directories…")
    print()

    susp_ext   = 0
    hi_ent     = 0
    checked    = 0
    total      = 0
    ioc_hits   = 0
    note_hits  = 0
    yara_hits  = 0
    quarantine = _get_quarantine() if do_quar else None
    q_count    = 0
    findings: List[Tuple[str, str]] = []
    maxb       = cfg.max_hash_mb * 1_048_576

    for root, _, files in os.walk(path):
        for fname in files:
            fp  = os.path.join(root, fname)
            ext = get_ext(fp)
            total += 1

            if cfg.is_excluded(fp) or os.path.islink(fp):
                continue

            # Extension check
            if ext in SUSPICIOUS_EXT:
                susp_ext += 1
                msg = f"[EXT] {fp}"
                print("\r\033[K  " + color("[EXT]", C.RED + C.BOLD) + "  " +
                      color(fp[:70], C.WHITE))
                _ALERT_LOG.add("critical", msg)
                findings.append((fp, "suspicious-ext"))

            # Ransom note check
            if cfg.ransom_note_detect:
                note = _IOC_DB.check_path(fp)
                if note:
                    note_hits += 1
                    print("\r\033[K  " + color("[NOTE]", C.MAGENTA + C.BOLD) + "  " +
                          color(f"{fp[:60]}  [{note}]", C.MAGENTA))
                    _ALERT_LOG.add("critical", f"[NOTE] {fp}  ioc={note}")

            # Entropy check (ignores valid compressed formats by magic)
            if ext not in NOISY_EXT:
                try:
                    if os.path.getsize(fp) > 4_096:
                        susp_e, e = file_entropy_suspicious(fp, ent_t, cfg.sample_bytes)
                        checked += 1
                        if susp_e:
                            hi_ent += 1
                            if hi_ent <= 30:
                                ec = C.RED + C.BOLD if e >= 7.5 else C.ORANGE
                                print("\r\033[K  " + color("[ENT]", ec) +
                                      "  " + color(f"H={e:.3f}  {fp[:58]}", C.DIM))
                            _ALERT_LOG.add("elevated", f"[ENT] H={e:.3f} {fp}")
                except Exception:
                    pass

            # IOC hash check
            if check_ioc:
                sha = file_sha256(fp, max_bytes=maxb)
                if sha:
                    label = _IOC_DB.check_hash(sha)
                    if label:
                        ioc_hits += 1
                        print("\r\033[K  " + color("[IOC]", C.RED + C.BOLD) + "  " +
                              color(f"{fp[:60]}  [{label}]", C.RED))
                        _ALERT_LOG.add("critical",
                            f"[IOC] {fp}  sha256={sha[:16]}  label={label}")
                        findings.append((fp, f"ioc:{label}"))

            # YARA
            if use_yara:
                rules = _YARA.match(fp, maxb)
                if rules:
                    yara_hits += 1
                    print("\r\033[K  " + color("[YARA]", C.RED + C.BOLD) + "  " +
                          color(f"{fp[:56]}  [{','.join(rules[:3])}]", C.RED))
                    _ALERT_LOG.add("critical", f"[YARA] {fp}  rules={','.join(rules)}")
                    findings.append((fp, f"yara:{rules[0]}"))

            if total % 100 == 0:
                print(f"\r\033[K  {color('[*]', C.CYAN)}  "
                      f"Scanned {color(str(total), C.WHITE)} files…",
                      end="", flush=True)

    print()
    if quarantine and findings:
        seen: Set[str] = set()
        for fp, why in findings:
            if fp in seen:
                continue
            seen.add(fp)
            if quarantine.quarantine(fp, reason=why):
                q_count += 1
    section("Scan Summary")
    row("Total files",      total)
    row("Entropy checked",  checked)
    row("Susp extensions",  susp_ext,  val_color=C.RED    if susp_ext  else C.GREEN)
    row("High entropy",     hi_ent,    val_color=C.ORANGE if hi_ent    else C.GREEN)
    row("Ransom notes",     note_hits, val_color=C.MAGENTA if note_hits else C.GREEN)
    row("IOC hash hits",    ioc_hits,  val_color=C.RED    if ioc_hits  else C.GREEN)
    if use_yara:
        row("YARA hits",    yara_hits, val_color=C.RED    if yara_hits else C.GREEN)
    if do_quar:
        row("Quarantined",  q_count,   val_color=C.YELLOW if q_count   else C.GREEN)

    total_threats = susp_ext + hi_ent + note_hits + ioc_hits + yara_hits
    print()
    if total_threats == 0:
        ok("No suspicious files found — system appears clean.")
    else:
        alert_print(f"Detected {total_threats} threat indicator(s)! "
                    f"Review findings and consider quarantine.")
