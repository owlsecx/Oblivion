from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
from datetime import date
from typing import List, Optional

from .deep_scan import show_scan
from .engine import C, GuardEngine, HAVE_PSUTIL, HAVE_WATCHDOG, HAVE_YARA, _ALERT_LOG, _CFG, _YARA, _running_engine, _set_engine, color, err, file_sha256, now_str, ok, plain, write_private
from .identity import __version__
from .integrity_check import make_baseline, show_verify
from .interrupt import single_interrupt
from .main_menu import _shutdown, main_menu
from .scan import as_json, scan_page, verify_page
from .settings import _startup

def daemon_mode() -> int:
    """Headless guard mode for systemd / background operation."""
    engine = GuardEngine(_CFG, _ALERT_LOG, echo=True)
    _set_engine(engine)
    print(f"[{now_str()}] Oblivion v{__version__} daemon starting…", flush=True)
    print(f"  Watching: {plain(', '.join(_CFG.watch_paths))}", flush=True)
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


def _parse_args(argv: Optional[List[str]]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="Oblivion",
        description=f"Oblivion {__version__} — Ransomware Shield & Security "
                    "Guard (owlsec.org). Run without options for the "
                    "interactive menu.",
        epilog="Exit code: 0 nothing found, 3 sign of ransomware or change found, 1 failed, 2 wrong option.")
    what = ap.add_mutually_exclusive_group()
    what.add_argument("--daemon", action="store_true",
                      help="run the guard headless (used by the systemd unit)")
    what.add_argument("--scan", metavar="DIR", help="check a folder once")
    what.add_argument("--baseline", metavar="DIR", help="remember the SHA-256 of every file of a folder")
    what.add_argument("--verify", metavar="DIR", help="compare a folder with what was remembered")
    what.add_argument("--accept", metavar="FILE", help="known and fine: not reported while its content stays the same")
    ap.add_argument("--reason", metavar="TEXT", help="why, for --accept")
    ap.add_argument("--yara", metavar="RULES", help="rule file or folder for --scan (default: the one of the settings)")
    ap.add_argument("--no-hash", action="store_true", help="--scan without the hash list")
    ap.add_argument("--html", metavar="FILE", help="report of --scan or --verify as a page")
    ap.add_argument("--json", metavar="FILE", help="report of --scan or --verify as JSON")
    ap.add_argument("--version", action="version",
                    version=f"Oblivion {__version__}  (watchdog={'yes' if HAVE_WATCHDOG else 'no'}, "
                            f"psutil={'yes' if HAVE_PSUTIL else 'no'}, "
                            f"yara={'yes' if HAVE_YARA else 'no'})")
    args = ap.parse_args(argv)
    if (args.html or args.json) and not (args.scan or args.verify):
        ap.error("--html and --json belong to --scan or --verify")
    if (args.yara or args.no_hash) and not args.scan:
        ap.error("--yara and --no-hash belong to --scan")
    if bool(args.accept) != bool((args.reason or "").strip()):
        ap.error("--accept FILE and --reason TEXT belong together")
    for folder in (args.scan, args.baseline, args.verify):
        if folder and not os.path.isdir(folder):
            ap.error(f"no such folder: {folder}")
    return args

def _accept(path: str, reason: str) -> int:
    path = os.path.abspath(path)
    sha = file_sha256(path) if os.path.isfile(path) else None
    if not sha:
        err(f"cannot be read: {plain(path)}")
        return 1
    _CFG.accepted[path] = {"sha256": sha, "reason": reason, "since": date.today().isoformat()}
    _CFG.save()
    ok(f"Accepted while its content stays the same: {plain(path)}")
    return 0

def _once(args: argparse.Namespace) -> int:
    """The jobs without a menu"""
    if args.accept:
        return _accept(args.accept, args.reason)
    if args.baseline:
        return 0 if make_baseline(args.baseline) else 1
    if args.scan:
        if args.yara and not _YARA.load(args.yara):
            err(f"YARA rules not loaded: {_YARA.error}")
            return 1
        res = show_scan(args.scan, _CFG.entropy_threshold, not args.no_hash, _YARA.ready)
        page, code = scan_page, 3 if res["indicators"] else 0 if res["files"] else 1
    else:
        res = show_verify(args.verify)
        if res is None:
            return 1
        page, code = verify_page, 3 if any(res["changes"][k] for k in ("modified", "added", "missing")) else 0
    for name, text in ((args.html, page), (args.json, as_json)):
        if name:
            write_private(name, text(res))
            ok(f"Report saved: {name}")
    return code

def run(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)
    single_interrupt()
    _startup()
    if args.daemon:
        return daemon_mode()

    # SIGTERM (e.g. terminal closed / kill) → clean stop. Ctrl+C keeps its
    # KeyboardInterrupt so it returns to the menu instead of ending the program.
    def _term(_s, _f):
        raise SystemExit(143)
    signal.signal(signal.SIGTERM, _term)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, _term)

    try:
        if args.scan or args.baseline or args.verify or args.accept:
            return _once(args)
        main_menu()
        return 0
    except KeyboardInterrupt:
        print(color("\n\n  [✔] Terminated — owlsec.org  🦉\n", C.YELLOW))
        return 130
    except EOFError:
        print()
        return 0
    except BrokenPipeError:                     # "Oblivion --scan DIR | head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1
    except OSError as exc:
        err(plain(exc))
        return 1
    finally:
        _shutdown(_running_engine())

def main() -> None:
    sys.exit(run())
