from __future__ import annotations

from . import engine

from . import engine

import platform
import sys

from .engine import C, CONFIG_FILE, _prompt_bool, _prompt_choice, banner, clear, color, err, nfo, ok, print_header, section, warn
from .engine import _CFG
from .systemd import _run, generate_service_file, install_systemd_service, remove_systemd_service

def systemd_module():
    clear(); banner()
    print_header("Systemd Integration")
    print()

    if platform.system() != "Linux":
        warn("Systemd integration is Linux-only."); return

    section("Service File Preview")
    svc = generate_service_file()
    for line in svc.strip().splitlines():
        print("  " + color("│", C.YELLOW) + "  " + color(line, C.DIM))
    print()

    nfo(f"Daemon uses config: {CONFIG_FILE}")
    nfo("Mode: " + ("MONITOR-ONLY (dry-run)" if _CFG.dry_run else
                    f"ACTIVE RESPONSE ({_CFG.kill_action})"))
    print()
    action = _prompt_choice("Action",
        ["I=Install", "E=Install+enable", "R=Remove", "T=Status", "N=Cancel"], "N")

    if action in ("I", "E"):
        if getattr(sys, "frozen", False) and "/tmp" in sys.executable:
            warn("Binary is running from /tmp — install it to a permanent path first.")
        ok_flag, path = install_systemd_service(enable=(action == "E"))
        if ok_flag:
            ok(f"Service installed: {path}")
            if action == "E":
                ok("Service enabled and started.")
            else:
                nfo("Enable & start: systemctl enable --now oblivion")
            nfo("Logs: journalctl -u oblivion -f")
        else:
            err(f"Install failed: {path}")

    elif action == "R":
        if _prompt_bool("Stop, disable and remove the service?", False):
            ok_flag, msg = remove_systemd_service()
            if ok_flag:
                ok(f"Service removed: {msg}")
            else:
                err(f"Remove failed: {msg}")

    elif action == "T":
        rc, out = _run(["systemctl", "status", "--no-pager", "oblivion.service"])
        for line in (out or "(no output)").splitlines()[:15]:
            print("  " + color("│", C.YELLOW) + "  " + color(line, C.DIM))
        if rc != 0:
            warn("Service not installed or not running.")
