from __future__ import annotations

from .engine import warn
from .engine import plain
from .engine import regular_files
import os
from typing import List, Tuple

from .engine import _ALERT_LOG
from .engine import C, _prompt, _prompt_float, _prompt_int, alert_print, banner, clear, color, err, nfo, ok, print_header, section
from .engine import _CFG
from .engine import NOISY_EXT
from .engine import file_entropy, get_ext, header_matches_ext

def entropy_check():
    clear(); banner()
    print_header("Entropy Check — Shannon Entropy Analysis")
    print()

    cfg   = _CFG
    src   = _prompt("File or folder path")
    if not src:
        err("No path provided."); return

    ent_t = _prompt_float("Entropy threshold", cfg.entropy_threshold)
    limit = _prompt_int("Max files to check", 500, lo=1, hi=100_000)

    unread: List[str] = []
    paths: List[str] = []
    if os.path.isfile(src):
        paths = [src]
    elif os.path.isdir(src):
        paths = [fp for fp, _ in regular_files(src, unread) if get_ext(fp) not in NOISY_EXT and not cfg.is_excluded(fp)]
    else:
        err("No such file or folder."); return

    nfo(f"Checking {min(len(paths), limit)} of {len(paths)} file(s)…")
    section("Results  (sorted by entropy desc)")

    results: List[Tuple[float, str]] = []
    small = 0
    for fp in paths[:limit]:
        e = file_entropy(fp, cfg.sample_bytes)
        if e is None:
            unread.append(fp)
        elif os.path.getsize(fp) < 512:
            small += 1
        else:
            results.append((e, fp))

    results.sort(reverse=True)

    hi_count = 0
    natural  = 0
    for e, fp in results[:300]:
        ec = (C.RED + C.BOLD if e >= 7.5  else
              C.ORANGE        if e >= ent_t else
              C.GREEN         if e < 4.0   else
              C.DIM)
        flag = ""
        if e >= ent_t:
            if header_matches_ext(fp):
                flag = color("  (valid compressed format)", C.DIM)
            else:
                flag = color("  ◀ HIGH", C.RED + C.BOLD)
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"H={e:.4f}", ec) + flag + "  " +
              color(plain(fp), C.DIM))
    for e, fp in results:
        if e >= ent_t:
            if header_matches_ext(fp):
                natural += 1
            else:
                hi_count += 1
    if len(results) > 300:
        nfo(f"(Showing top 300 of {len(results)} results)")
    if natural:
        nfo(f"{natural} high-entropy file(s) have a valid header for their "
            "extension (zip/jpg/…) and are not counted.")

    print()
    if small:
        nfo(f"{small} file(s) below 512 bytes: too small for a statement.")
    if unread:
        warn(f"{len(unread)} place(s) could not be read.")
    if not results:
        warn("Nothing was measured.")
    elif hi_count:
        alert_print(f"{hi_count} file(s) above entropy threshold {ent_t}")
        _ALERT_LOG.add("elevated",
            f"Entropy check: {hi_count} files above H≥{ent_t} in {src}")
    else:
        ok(f"No files above entropy threshold {ent_t}")

    # Distribution summary
    if results:
        section("Entropy Distribution")
        bins   = [0] * 9
        labels = ["0-1","1-2","2-3","3-4","4-5","5-6","6-7","7-7.5","7.5-8"]
        for e, _ in results:
            b = min(int(e), 7) if e < 7.5 else 8 if e >= 7.5 else 7
            bins[b] += 1
        bar_max = max(bins) or 1
        for label, cnt in zip(labels, bins):
            bar_len = int(cnt / bar_max * 30)
            bc = C.RED if label.startswith("7.5") else \
                 C.ORANGE if label.startswith(("6","7")) else C.DIM
            print("  " + color("│", C.YELLOW) + "  " +
                  color(label.rjust(7), C.DIM) + "  " +
                  color("█" * bar_len, bc) + color(f" {cnt}", C.WHITE))
