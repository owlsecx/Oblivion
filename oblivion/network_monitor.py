from __future__ import annotations

from .engine import plain
from .engine import warn
from .engine import _ALERT_LOG
from .engine import C, HAVE_PSUTIL, _prompt_bool, banner, clear, color, err, human_size, nfo, ok, print_header, row, section
from .engine import SUSPICIOUS_PORTS
from .engine import scan_network

def network_monitor():
    clear(); banner()
    print_header("Network Monitor — Suspicious Connection Scan")
    print()

    if not HAVE_PSUTIL:
        err("psutil not installed — pip install psutil"); return

    nfo("Scanning active network connections…")
    result = scan_network()
    if result.get("error"):
        err(result["error"])
        warn("Nothing can be said about the connections."); return

    section("Summary")
    total_foreign = len(result.get("all_foreign", []))
    susp_port     = len(result.get("suspicious_ports", []))
    row("Foreign connections",  total_foreign)
    row("Suspicious-port conns",susp_port,
        val_color=C.RED if susp_port else C.GREEN)

    host_sent = result.get("host_bytes_sent")
    host_recv = result.get("host_bytes_recv")
    if host_sent is not None:
        row("Host bytes sent",  human_size(host_sent))
        row("Host bytes recv",  human_size(host_recv or 0))

    if susp_port:
        section(f"Suspicious Port Connections  ({susp_port})")
        for c in result["suspicious_ports"]:
            print("  " + color("[SUSP]", C.RED + C.BOLD) + "  " +
                  color(f"PID={str(c.get('pid','?')).ljust(7)}", C.YELLOW) +
                  color(f"{plain(c.get('name','?'))[:16]:<17}", C.WHITE) +
                  color(f"→ {c['rip']}:{c['rport']}", C.RED) +
                  color(f"  status={c.get('status','?')}", C.DIM))
            _ALERT_LOG.add("critical",
                f"[NET] suspicious port conn to {c['rip']}:{c['rport']} "
                f"PID={c.get('pid','?')} ({c.get('name','?')})")

    if _prompt_bool("Show all foreign connections?", False):
        section(f"All Foreign Connections  ({total_foreign})")
        for c in result.get("all_foreign", [])[:50]:
            cc = C.RED if c.get("rport") in SUSPICIOUS_PORTS else C.DIM
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"{c['rip']}:{c['rport']}", cc) +
                  color(f"  PID={c.get('pid','?')} {plain(c.get('name','?'))}  {c.get('status','')}",
                        C.DIM))

        if total_foreign > 50:
            nfo(f"... and {total_foreign - 50} more.")
    if susp_port == 0:
        ok("No connection uses a port known from remote control tools, Tor or IRC.")
