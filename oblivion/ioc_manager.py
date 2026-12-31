from __future__ import annotations

from .engine import warn
import os

from .engine import _ALERT_LOG
from .engine import C, HAVE_YARA, _prompt, _prompt_choice, alert_print, banner, clear, color, err, nfo, ok, print_header, section
from .engine import _CFG
from .engine import file_sha256
from .engine import IOCDatabase, SHA256_RE, _IOC_DB, _YARA

def ioc_manager():
    clear(); banner()
    print_header("IOC Manager — Hash & Pattern Database")
    print()

    ioc = _IOC_DB
    h_count, p_count = ioc.stats()
    nfo(f"Hashes: {color(str(h_count), C.CYAN)}   "
        f"Patterns: {color(str(p_count), C.CYAN)}")
    print()

    nfo("YARA: " + (color(f"loaded ({_CFG.yara_rules_path})", C.GREEN) if _YARA.ready
                     else color("not available — pip install yara-python", C.DIM)
                     if not HAVE_YARA else color("no rules loaded", C.DIM)))
    print()

    action = _prompt_choice("Action",
        ["A=Add-hash", "I=Import-hashes", "P=Add-pattern", "D=Del-pattern",
         "R=Remove-hash", "L=List", "F=Check-file", "Y=YARA-rules", "N=Cancel"],
        "N")

    try:
        _ioc_action(ioc, action, h_count)
    except OSError as exc:
        err(f"I/O error: {exc}")


def _ioc_action(ioc: IOCDatabase, action: str, h_count: int):
    if action == "A":
        sha  = _prompt("SHA-256 hash").strip().lower()
        lbl  = _prompt("Label (optional)")
        if SHA256_RE.match(sha):
            ioc.add_hash(sha, lbl)
            ioc.save()
            ok(f"Hash added: {sha[:16]}…  [{lbl or 'unlabelled'}]")
        else:
            err("Invalid SHA-256 hash (must be 64 hex chars).")

    elif action == "I":
        fp = _prompt("Hash list file (one sha256[,label] per line)")
        if not os.path.isfile(fp):
            err("File not found."); return
        added, skipped = ioc.import_file(fp)
        ioc.save()
        ok(f"Imported {added} hash(es), skipped {skipped} invalid line(s).")

    elif action == "P":
        pat = _prompt("Filename pattern (fnmatch, e.g. *.locked)")
        if pat:
            ioc.add_pattern(pat)
            ioc.save()
            ok(f"Pattern added: {pat}")

    elif action == "D":
        pat = _prompt("Pattern to remove")
        if ioc.remove_pattern(pat):
            ioc.save()
            ok("Pattern removed.")
        else:
            err("Pattern not found.")

    elif action == "R":
        sha = _prompt("SHA-256 to remove").strip()
        if ioc.remove_hash(sha):
            ioc.save()
            ok("Hash removed.")
        else:
            err("Hash not found.")

    elif action == "Y":
        if not HAVE_YARA:
            err("yara-python not installed — pip install yara-python"); return
        rp = _prompt("YARA rule file or directory (blank = disable)",
                     _CFG.yara_rules_path)
        rp = os.path.abspath(os.path.expanduser(rp)) if rp else ""
        if not rp:
            _YARA.load("")
            _CFG.yara_rules_path = ""
            _CFG.save()
            ok("YARA disabled.")
        elif _YARA.load(rp):
            _CFG.yara_rules_path = rp
            _CFG.save()
            ok(f"YARA rules compiled and saved: {rp}")
        else:
            err(f"YARA load failed: {_YARA.error}")

    elif action == "L":
        section("Hashes")
        for sha, lbl in list(ioc.all_hashes().items())[:50]:
            print("  " + color("│", C.YELLOW) + "  " +
                  color(sha, C.CYAN) + "  " +
                  color(lbl or "(no label)", C.DIM))
        if h_count > 50:
            nfo(f"… and {h_count-50} more.")
        section("Patterns")
        for pat in ioc.all_patterns():
            print("  " + color("│", C.YELLOW) + "  " + color(pat, C.YELLOW))

    elif action == "F":
        fp = _prompt("File path to check")
        if not os.path.isfile(fp):
            err("File not found."); return
        if _YARA.ready:
            rules = _YARA.match(fp, _CFG.max_hash_mb * 1_048_576)
            if rules:
                alert_print(f"YARA MATCH — {', '.join(rules)}")
                _ALERT_LOG.add("critical", f"YARA check hit: {fp} rules={','.join(rules)}")
            else:
                why = _YARA.failed.pop(fp, "above the size limit" if os.path.getsize(fp) > _CFG.max_hash_mb * 1_048_576 else "")
                warn(f"YARA rules not run: {why}") if why else ok("No YARA rule matched.")
        sha = file_sha256(fp)
        nfo(f"SHA-256: {sha}")
        if sha:
            label = ioc.check_hash(sha)
            if label:
                alert_print(f"IOC MATCH — hash label: {label}")
                _ALERT_LOG.add("critical",
                    f"IOC check hit: {fp}  sha256={sha[:16]}  label={label}")
            else:
                ok("Hash not in IOC database.")
        else:
            err("File cannot be read.")
        note = ioc.check_path(fp)
        if note:
            alert_print(f"IOC MATCH — path pattern: {note}")
        else:
            ok("Path pattern not flagged.")
