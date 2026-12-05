from __future__ import annotations

from . import engine

from . import engine

import argparse
import signal
import sys
import threading
from typing import List, Optional

from . import __version__
from .engine import _ALERT_LOG
from .engine import C, HAVE_PSUTIL, HAVE_WATCHDOG, HAVE_YARA, color, now_str
from .engine import _CFG
from .engine import GuardEngine
from .main_menu import _shutdown, main_menu
from .settings import _startup


def daemon_mode() -> int:
    """Headless guard mode for systemd / background operation."""
    _startup()
    engine = GuardEngine(_CFG, _ALERT_LOG, echo=True)
    engine._ENGINE = engine
    print(f"[{now_str()}] Oblivion v{__version__} daemon starting…", flush=True)
    print(f"  Watching: {', '.join(_CFG.watch_paths)}", flush=True)
    print("  Mode    : " + ("MONITOR-ONLY (dry-run)" if _CFG.dry_run else
          f"ACTIVE RESPONSE ({_CFG.kill_action})"), flush=True)

    stop_evt = threading.Event()

    def _sig(signum, _frame):
        print(f"[{now_str()}] Signal {signum} received — stopping guard…", flush=True)
        stop_evt.set()

    signal.signal(signal.SIGINT,  _sig)
    signal.signal(signal.SIGTERM, _sig)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, _sig)

    if not engine.start():
        print("Failed to start guard engine.", file=sys.stderr, flush=True)
        return 1

    while engine.running and not stop_evt.is_set():
        stop_evt.wait(5)
    engine.stop()
    print(f"[{now_str()}] Oblivion daemon stopped.", flush=True)
    return 0


def _parse_args(argv: List[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="Oblivion",
        description=f"Oblivion v{__version__} — Ransomware Shield & Security "
                    "Guard (owlsec.org). Run without options for the "
                    "interactive menu.")
    ap.add_argument("--daemon", action="store_true",
                    help="run the guard headless (used by the systemd unit)")
    ap.add_argument("--version", action="version",
                    version=f"Oblivion v{__version__}  (watchdog={'yes' if HAVE_WATCHDOG else 'no'}, "
                            f"psutil={'yes' if HAVE_PSUTIL else 'no'}, "
                            f"yara={'yes' if HAVE_YARA else 'no'})")
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    if args.daemon:
        return daemon_mode()

    # SIGTERM (e.g. terminal closed / kill) → clean stop. SIGINT keeps its
    # default KeyboardInterrupt so Ctrl+C returns to the menu instead of
    # killing the whole program.
    def _term(_s, _f):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _term)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, _term)

    try:
        main_menu()
        return 0
    except KeyboardInterrupt:
        _shutdown(engine._ENGINE)
        print(color("\n\n  [✔] Terminated — owlsec.org  🦉\n", C.YELLOW))
        return 0
    except Exception as exc:
        _shutdown(engine._ENGINE)
        print(color(f"\n  [✘] Fatal: {exc}", C.RED))
        import traceback
        traceback.print_exc()
        return 1
