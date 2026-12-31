from __future__ import annotations

import socket
from datetime import datetime
from typing import Optional

from .engine import _ALERT_LOG
from .engine import C, HAVE_PSUTIL, HAVE_WATCHDOG, HAVE_YARA, banner, clear, color, err, is_root, nfo, pause, show_help, warn
from .engine import _CFG
from .engine import GuardEngine
from .deep_scan import deep_scan
from .entropy_check import entropy_check
from .integrity_check import integrity_check
from .ioc_manager import ioc_manager
from .live_guard import live_guard
from .network_monitor import network_monitor
from .process_manager import process_manager
from .quarantine_viewer import module_quarantine
from .settings import settings
from .systemd_module import systemd_module
from .threat_log import threat_log
from .engine import _get_engine
from .engine import threat_level

def _shutdown(engine: Optional[GuardEngine]):
    if engine and engine.running:
        nfo("Stopping guard…")
        engine.stop()


def main_menu():
    first = True
    while True:
        if not first:                   # what was said at the start stays readable
            clear()
        first = False
        banner()

        now_dt  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        host    = socket.gethostname()
        print(color(f"  {now_dt}  ·  {host}", C.DIM))

        deps = [
            ("watchdog", HAVE_WATCHDOG),
            ("psutil",   HAVE_PSUTIL),
            ("yara",     HAVE_YARA),
            ("root",     is_root()),
        ]
        chip_str = "  "
        for name, ok_flag in deps:
            chip_str += (color(f" {name} ", C.GREEN + C.BG_DARK)
                         if ok_flag
                         else color(f" {name} ", C.RED + C.BG_DARK))
            chip_str += " "
        mode = (color(" DRY-RUN ", C.GREEN + C.BG_DARK) if _CFG.dry_run
                else color(" ACTIVE-RESPONSE ", C.RED + C.BOLD + C.BG_DARK))
        print(chip_str + mode)

        engine  = _get_engine()
        g_color = C.GREEN + C.BOLD if engine.running else C.DIM
        g_text  = "● ACTIVE" if engine.running else "○ OFFLINE"
        snap    = engine.snapshot()
        score   = snap.get("score", 0)
        lv, lc  = threat_level(score)
        guard_line = (f"  {color('Guard:', C.DIM)} {color(g_text, g_color)}")
        if engine.running:
            guard_line += (f"  │  {color('Score:', C.DIM)} "
                           f"{color(f'{score} [{lv}]', lc)}"
                           f"  │  {color('Detections:', C.DIM)} {snap.get('detections', 0)}")
        print(guard_line)
        print()

        items = [
            ("1", "Live Guard        ", "Start/stop real-time ransomware monitor",   C.RED),
            ("2", "Deep Scan         ", "Full folder threat analysis",               C.CYAN),
            ("3", "Process Manager   ", "Inspect, suspend, resume or kill processes", C.YELLOW),
            ("4", "Entropy Check     ", "Visualize file entropy distribution",       C.MAGENTA),
            ("5", "Threat Log        ", "View, filter & export alert history",       C.ORANGE),
            ("6", "Quarantine        ", "Review, restore or delete quarantined files",C.RED),
            ("7", "Integrity Check   ", "SHA-256 baseline creation & verification",  C.BLUE),
            ("8", "Network Monitor   ", "Scan active connections for threats",        C.GREEN),
            ("9", "IOC Manager       ", "Hash, pattern & YARA rule database",         C.CYAN),
            ("S", "Systemd Service   ", "Install / remove as system service",         C.DIM + C.WHITE),
            ("X", "Settings          ", "Thresholds, paths, response mode",           C.DIM + C.WHITE),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) + "  " +
                  color(name, C.WHITE) + " " +
                  color("─ " + desc, C.DIM))
        print()
        print(color("  [H]", C.YELLOW) + color("  Help              ", C.WHITE) +
              color("─ Detection logic, response & dependencies", C.DIM))
        print(color("  [0]", C.RED)    + color("  Exit", C.WHITE))
        print()
        print(color("─" * 64, C.CYAN))

        try:
            choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except KeyboardInterrupt:
            print()
            choice = "0"

        dispatch = {
            "1": live_guard,
            "2": deep_scan,
            "3": process_manager,
            "4": entropy_check,
            "5": threat_log,
            "6": module_quarantine,
            "7": integrity_check,
            "8": network_monitor,
            "9": ioc_manager,
            "S": systemd_module,
            "X": settings,
        }

        if choice in ("0", "Q", "EXIT"):
            _shutdown(engine)
            print(color("\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
            return
        elif choice == "H":
            clear(); banner(); show_help(); pause()
        elif choice in dispatch:
            try:
                dispatch[choice]()
            except KeyboardInterrupt:
                print()
                warn("Interrupted.")
            except EOFError:
                raise
            except Exception as exc:          # a module bug must not kill the guard
                err(f"Module error: {exc}")
                _ALERT_LOG.add("warn", f"Module {choice} error: {exc!r}")
            pause()
        else:
            err("Invalid option — press H for help."); pause()
