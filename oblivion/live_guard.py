from __future__ import annotations

from .engine import new_line
from .engine import plain
import os
import time
from datetime import datetime

from .engine import C, HAVE_PSUTIL, HAVE_WATCHDOG, _confirm_typed, _prompt_bool, _prompt_choice, banner, clear, color, err, is_root, nfo, ok, print_header, row, section, warn
from .engine import _CFG
if HAVE_PSUTIL:
    from .engine import psutil
from .engine import GuardEngine
from .engine import _YARA
from .engine import _get_engine
from .engine import find_write_culprits, proc_protection_reason
from .engine import threat_level

def live_guard():
    clear(); banner()
    print_header("Live Guard — Real-time Ransomware Monitor",
                 f"Watching {len(_CFG.watch_paths)} path(s)")
    print()

    cfg    = _CFG
    engine = _get_engine()

    if not HAVE_WATCHDOG:
        err("watchdog not installed  →  pip install watchdog"); return
    if not HAVE_PSUTIL:
        warn("psutil not installed — process kill disabled  →  pip install psutil")

    section("Watch Paths")
    for i, p in enumerate(cfg.watch_paths, 1):
        exists = os.path.isdir(p)
        ec     = C.GREEN if exists else C.RED
        print("  " + color("│", C.YELLOW) + f"  [{i}] " +
              color(p, ec))

    section("Configuration")
    row("Behavior window",  f"{cfg.behavior_window}s")
    row("Burst threshold",  cfg.burst_threshold)
    row("Unique threshold", cfg.unique_threshold)
    row("Entropy cutoff",   cfg.entropy_threshold)
    row("High-ent trigger", cfg.high_ent_trigger)
    row("Alert cooldown",   f"{cfg.alert_cooldown}s")
    row("Mode",             color("MONITOR-ONLY (dry-run)", C.GREEN) if cfg.dry_run
                            else color("ACTIVE RESPONSE", C.RED + C.BOLD))
    row("Auto-respond",     color(f"YES ({cfg.kill_action})", C.RED) if cfg.auto_kill else color("NO", C.DIM))
    row("Auto-quarantine",  color("YES", C.RED)  if cfg.auto_quarantine else color("NO", C.DIM))
    row("IOC check",        color("ON",  C.GREEN) if cfg.ioc_check_enabled else color("OFF", C.DIM))
    row("YARA rules",       color(cfg.yara_rules_path, C.GREEN) if _YARA.ready else color("none", C.DIM))
    if not is_root():
        warn("Not running as root — other users' processes cannot be contained.")
    print()

    if engine.running:
        warn("Guard is already ACTIVE (running in background)!")
        choice = _prompt_choice("Action", ["S=Stop", "V=Stats", "R=Respond-now"], "V")
        if choice == "S":
            engine.stop()
            ok("Guard stopped.")
        elif choice == "R":
            _manual_respond(engine)
        else:
            _show_live_stats(engine)
        return

    if not _prompt_bool("Start live guard now?", True):
        return

    if engine.start():
        ok(f"Guard ACTIVATED — {len(cfg.watch_paths)} path(s) monitored")
        nfo("Press Ctrl+C to stop and return to menu.")
        print()
        print(color("─" * 64, C.CYAN))
        header = (color("  Time      ", C.DIM) +
                  color("events", C.WHITE) + "  " +
                  color("unique", C.CYAN)  + "  " +
                  color("hi_ent", C.YELLOW) + "  " +
                  color("susp", C.ORANGE) + "  " +
                  color("notes", C.MAGENTA) + "  " +
                  color("score", C.WHITE) + "  " +
                  color("level", C.WHITE))
        print(header)
        print(color("  " + "─" * 60, C.DIM))
        nfo("Ctrl+C → choose to stop the guard or keep it running in background.")
        try:
            while engine.running:
                s        = engine.snapshot()
                lv, _    = threat_level(s["score"])
                lc       = (C.RED    if s["score"] >= 60 else
                            C.ORANGE if s["score"] >= 30 else
                            C.GREEN)
                uptime   = ""
                if s["start_time"]:
                    try:
                        delta = datetime.now() - datetime.strptime(
                            s["start_time"], "%Y-%m-%d %H:%M:%S")
                        m, sec = divmod(int(delta.total_seconds()), 60)
                        h, m   = divmod(m, 60)
                        uptime = f" up {h:02d}:{m:02d}:{sec:02d}"
                    except Exception:
                        pass
                print(
                    f"{new_line()}  {color(datetime.now().strftime('%H:%M:%S'), C.DIM)}"
                    f"  ev={color(str(s['events']).rjust(4),  C.WHITE)}"
                    f"  uq={color(str(s['unique']).rjust(3),  C.CYAN)}"
                    f"  he={color(str(s['hi_ent']).rjust(3),  C.YELLOW)}"
                    f"  sx={color(str(s['susp_ext']).rjust(3),C.ORANGE)}"
                    f"  rn={color(str(s['ransom_notes']).rjust(2), C.MAGENTA)}"
                    f"  [{color(str(s['score']).rjust(3), lc)}  "
                    f"{color(lv[:8], lc)}]"
                    f"{color(uptime, C.DIM)}   ",
                    end="", flush=True)
                time.sleep(1)
        except KeyboardInterrupt:
            print()
            try:
                keep = _prompt_bool("Keep guard running in background?", False)
            except (KeyboardInterrupt, EOFError):
                engine.stop()
                raise
            if keep:
                ok("Guard continues in background (status shown in main menu).")
            else:
                engine.stop()
                ok("Guard stopped.")
            _show_live_stats(engine)
    else:
        err("Failed to start guard — check watch paths and dependencies.")


def _manual_respond(engine: GuardEngine):
    """Operator-triggered containment with explicit confirmation."""
    with engine._lock:
        files = {p for _, _, p in engine.recent_events}
    if not files:
        nfo("No recent file activity in the behavior window."); return
    culprits = find_write_culprits(files)
    strong = {pid: v for pid, v in culprits.items() if v[2]}
    if not strong:
        nfo("No process has the recent burst files open for writing.")
        for pid, (name, hits, _) in culprits.items():
            nfo(f"Weak match (same directory): PID={pid} {plain(name)}")
        return
    section("Culprits")
    for pid, (name, hits, _) in strong.items():
        try:
            why = proc_protection_reason(psutil.Process(pid))
        except Exception:
            why = "process exited"
        print("  " + color("│", C.YELLOW) + "  " + color(f"PID={pid}", C.YELLOW) +
              "  " + color(plain(name), C.RED) + "  " + color(plain(hits[0]), C.DIM) +
              (color(f"  [protected: {why}]", C.GREEN) if why else ""))
    action = engine.cfg.kill_action
    if _confirm_typed(f"{action.upper()} {len(strong)} process(es)"):
        n = engine.respond(files, force_act=True)
        ok(f"{action} applied to {n} process(es).")


def _show_live_stats(engine: GuardEngine):
    section("Session Statistics")
    s  = engine.snapshot()
    lv, lc = threat_level(s["score"])
    row("Events/window",  s["events"])
    row("Unique files",   s["unique"])
    row("High entropy",   s["hi_ent"],        val_color=C.YELLOW)
    row("Susp extensions",s["susp_ext"],      val_color=C.ORANGE)
    row("Ransom notes",   s["ransom_notes"],  val_color=C.MAGENTA)
    row("IOC/YARA hits",  s.get("ioc", 0),    val_color=C.RED)
    row("Detections",     s.get("detections", 0), val_color=C.RED)
    row("Procs contained",s["killed"],        val_color=C.RED)
    row("Quarantined",    s["quarantined"],   val_color=C.RED)
    row("Threat score",   color(f"{s['score']}  [{lv}]", lc))
    if s.get("dropped"):
        row("Dropped events", s["dropped"], val_color=C.ORANGE)
    if s.get("start_time"):
        row("Started at",  s["start_time"])
