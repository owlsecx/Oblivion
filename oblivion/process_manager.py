from __future__ import annotations

from .engine import plain
import os
import time
from typing import Any, Dict, Optional

from .engine import _ALERT_LOG
from .engine import C, HAVE_PSUTIL, _confirm_typed, _prompt, _prompt_bool, _prompt_choice, alert_print, banner, clear, color, err, is_root, nfo, ok, print_header, section, warn
from .engine import _CFG
if HAVE_PSUTIL:
    from .engine import psutil
from .engine import file_sha256
from .engine import _IOC_DB, _YARA
from .engine import act_on_process, keyword_suspects, proc_protection_reason

def process_manager():
    clear(); banner()
    print_header("Process Manager — Suspicious Process Detection",
                 "Suspend is reversible (SIGSTOP); terminate is not.")
    print()

    if not HAVE_PSUTIL:
        err("psutil not installed — pip install psutil"); return
    if not is_root():
        warn("Not root — other users' processes may be inaccessible.")

    section("Keyword scan (review only — names can be spoofed)")
    suspects = keyword_suspects()
    for pid, name, why in suspects:
        tag = color(f"  [protected: {why}]", C.GREEN) if why else ""
        print("  " + color("[SUS]", C.RED + C.BOLD) + "  " +
              color(f"PID={str(pid).ljust(7)}", C.YELLOW) +
              color(plain(name), C.RED) + tag)
    if not suspects:
        ok("No processes match ransomware-family keywords.")

    stopped = []
    for p in psutil.process_iter(["pid", "name", "status"]):
        try:
            if p.info.get("status") == psutil.STATUS_STOPPED:
                stopped.append((p.pid, p.info.get("name") or "?"))
        except Exception:
            pass
    if stopped:
        section("Suspended (stopped) processes — resumable")
        for pid, name in stopped:
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"PID={str(pid).ljust(7)}", C.YELLOW) + color(plain(name), C.WHITE))

    print()
    action = _prompt_choice("Action",
        ["S=Suspend", "R=Resume", "T=Terminate", "E=Exe-IOC-scan",
         "C=Top-CPU", "N=Done"], "N")

    if action in ("S", "R", "T"):
        verb = {"S": "suspend", "R": "resume", "T": "terminate"}[action]
        raw = _prompt(f"PID(s) to {verb} (comma-separated)")
        pids = []
        for tok in raw.replace(" ", "").split(","):
            if tok.isdigit():
                pids.append(int(tok))
            elif tok:
                err(f"Invalid PID: {tok}")
        if not pids:
            return
        for pid in list(pids):
            try:
                p = psutil.Process(pid)
                nfo(plain(f"PID {pid}: {p.name()}  user={p.username()}  "
                          f"cmd={' '.join(p.cmdline())}"))
                why = proc_protection_reason(p)
                if why and verb != "resume":
                    warn(f"PID {pid} is protected ({why}) — skipped.")
                    pids = [x for x in pids if x != pid]
            except Exception as exc:
                err(f"PID {pid}: {exc}")
                pids = [x for x in pids if x != pid]
        if not pids:
            return
        confirmed = (_confirm_typed(f"TERMINATE {len(pids)} process(es)")
                     if verb == "terminate"
                     else _prompt_bool(f"{verb.capitalize()} {len(pids)} process(es)?", False))
        if confirmed:
            for pid in pids:
                ok_flag, msg = act_on_process(pid, verb)
                (ok if ok_flag else err)(msg)

    elif action == "E":
        if not (_IOC_DB.stats()[0] or _YARA.ready):
            warn("IOC DB is empty and no YARA rules loaded — nothing to match.")
            return
        section("Scanning process executables")
        seen: Dict[str, Optional[str]] = {}
        hidden = 0
        hits = 0
        maxb = _CFG.max_hash_mb * 1_048_576
        for p in psutil.process_iter(["pid", "name", "exe"]):
            exe = p.info.get("exe")
            if not exe or not os.path.isfile(exe):
                hidden += p.ppid() != 2 and p.pid != 2        # kernel threads have none
                continue
            if exe not in seen:
                label = None
                sha = file_sha256(exe, max_bytes=maxb)
                if sha:
                    label = _IOC_DB.check_hash(sha)
                if not label and _YARA.ready:
                    r = _YARA.match(exe, maxb)
                    label = f"yara:{','.join(r)}" if r else None
                seen[exe] = label
            if seen[exe]:
                hits += 1
                alert_print(f"PID={p.pid} {p.info.get('name')}  {exe}  [{seen[exe]}]")
                _ALERT_LOG.add("critical",
                    f"[PROC-IOC] PID={p.pid} exe={exe} match={seen[exe]}")
        if hits:
            nfo("Use Suspend/Terminate above to contain matching processes.")
        else:
            ok(f"No IOC/YARA matches in {len(seen)} executables.")
        if hidden:
            warn(f"{hidden} process(es) not checked: their program cannot be seen by this user or was deleted.")

    elif action == "C":
        section("Top 20 by CPU  (sampling 1s)")
        procs_snap: Dict[int, Any] = {}
        for p in psutil.process_iter(["pid", "name"]):
            try:
                p.cpu_percent(interval=None)
                procs_snap[p.pid] = p
            except Exception:
                pass
        time.sleep(1)
        results = []
        for pid, p in procs_snap.items():
            try:
                cpu = p.cpu_percent(interval=None)
                mem = p.memory_percent()
                results.append((cpu, mem, pid, p.name() or "?"))
            except Exception:
                pass
        results.sort(reverse=True)
        for cpu, mem, pid, name in results[:20]:
            cc = C.RED if cpu > 50 else C.YELLOW if cpu > 20 else C.DIM
            print("  " + color("│", C.YELLOW) + "  " +
                  color(str(pid).rjust(7), C.DIM) + "  " +
                  color(plain(name)[:30].ljust(32), C.WHITE) +
                  color(f"CPU={cpu:5.1f}%", cc) + "  " +
                  color(f"MEM={mem:4.1f}%", C.DIM))
