from __future__ import annotations



import html as _html
import json
import logging.handlers
import os
import socket
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__

class AlertLog:
    _RATE_WINDOW = 5   # seconds
    _RATE_MAX    = 20  # max identical msgs per window

    def __init__(self, limit: int = 5_000):
        self._entries: List[Dict] = []
        self._limit   = limit
        self._lock    = threading.Lock()
        self._rlock   = threading.Lock()
        self._rate: Dict[str, deque] = defaultdict(deque)
        self._syslog_handler: Optional[logging.Handler] = None
        self._file_logger = self._setup_file_logger()

    def _setup_file_logger(self) -> logging.Logger:
        logger = logging.getLogger("oblivion")
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        if not logger.handlers:
            try:
                CONFIG_DIR.mkdir(parents=True, exist_ok=True)
                fh = logging.handlers.RotatingFileHandler(
                    LOG_FILE, maxBytes=5_242_880, backupCount=3,
                    encoding="utf-8")
                fh.setFormatter(logging.Formatter(
                    "%(asctime)s  %(levelname)-8s  %(message)s"))
                logger.addHandler(fh)
            except Exception:
                # Read-only home etc. — keep running, log in memory only.
                logger.addHandler(logging.NullHandler())
        return logger

    def enable_syslog(self):
        if self._syslog_handler:
            return
        try:
            addr = "/dev/log" if Path("/dev/log").exists() else ("localhost", 514)
            sh   = logging.handlers.SysLogHandler(address=addr)
            sh.setFormatter(logging.Formatter("oblivion: %(message)s"))
            self._file_logger.addHandler(sh)
            self._syslog_handler = sh
        except Exception as exc:
            warn(f"Syslog unavailable: {exc}")

    def disable_syslog(self):
        if self._syslog_handler:
            self._file_logger.removeHandler(self._syslog_handler)
            self._syslog_handler = None

    def set_limit(self, limit: int):
        with self._lock:
            self._limit = max(100, int(limit))
            if len(self._entries) > self._limit:
                self._entries = self._entries[-self._limit:]

    def _rate_ok(self, msg: str) -> bool:
        """Return True if not rate-limited (thread-safe, self-pruning)."""
        key = msg[:60]
        now = time.time()
        with self._rlock:
            if len(self._rate) > 2_000:          # prune stale keys
                for k in [k for k, d in self._rate.items()
                          if not d or now - d[-1] > self._RATE_WINDOW]:
                    del self._rate[k]
            dq = self._rate[key]
            while dq and now - dq[0] > self._RATE_WINDOW:
                dq.popleft()
            if len(dq) >= self._RATE_MAX:
                return False
            dq.append(now)
            return True

    def add(self, level: str, msg: str, skip_rate: bool = False) -> bool:
        """Record an alert. Returns False if it was rate-limited."""
        if not skip_rate and not self._rate_ok(msg):
            return False
        with self._lock:
            entry = {"ts": now_str(), "level": level, "msg": msg}
            self._entries.append(entry)
            if len(self._entries) > self._limit:
                self._entries = self._entries[-self._limit :]
        lvl_map = {
            "ok": logging.INFO, "info": logging.INFO,
            "warn": logging.WARNING, "elevated": logging.WARNING,
            "critical": logging.CRITICAL, "dim": logging.DEBUG,
        }
        try:
            self._file_logger.log(lvl_map.get(level, logging.INFO), msg)
        except Exception:
            pass
        return True

    def all(self) -> List[Dict]:
        with self._lock:
            return list(self._entries)

    def clear(self):
        with self._lock:
            self._entries.clear()

    def save_json(self, out_dir: str) -> str:
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, f"oblivion_log_{ts_compact()}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.all(), f, indent=2)
        return path

    def save_html(self, out_dir: str) -> str:
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, f"oblivion_report_{ts_compact()}.html")
        entries = self.all()
        level_colors = {
            "critical": "#e74c3c", "elevated": "#e67e22",
            "warn": "#f1c40f",     "ok": "#2ecc71",
            "info": "#3498db",     "dim": "#7f8c8d",
        }
        rows = ""
        for e in entries:
            lc = level_colors.get(e.get("level","info"), "#ecf0f1")
            rows += (f"<tr><td style='color:#7f8c8d'>{_html.escape(str(e.get('ts','')))}</td>"
                     f"<td style='color:{lc};font-weight:bold'>"
                     f"{_html.escape(str(e.get('level','')).upper())}</td>"
                     f"<td>{_html.escape(str(e.get('msg','')))}</td></tr>\n")
        html = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8">
<title>Oblivion Report — {now_str()}</title>
<style>
  body{{background:#0d1117;color:#c9d1d9;font-family:monospace;padding:24px}}
  h1{{color:#e74c3c}} h2{{color:#58a6ff}}
  table{{border-collapse:collapse;width:100%}}
  th{{background:#161b22;padding:8px;text-align:left;color:#58a6ff}}
  td{{padding:6px 10px;border-bottom:1px solid #21262d}}
  tr:hover{{background:#161b22}}
</style></head>
<body>
  <h1>🦉 Oblivion Threat Report</h1>
  <h2>Generated: {now_str()} &nbsp;|&nbsp; Host: {_html.escape(socket.gethostname())} &nbsp;|&nbsp; Oblivion v{__version__}</h2>
  <table>
    <tr><th>Timestamp</th><th>Level</th><th>Message</th></tr>
    {rows}
  </table>
</body></html>"""
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        return path


_ALERT_LOG = AlertLog()




import re
from datetime import datetime
from typing import Any, List


try:
    import psutil
    HAVE_PSUTIL = True
except ImportError:
    HAVE_PSUTIL = False


try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    HAVE_WATCHDOG = True
except ImportError:
    HAVE_WATCHDOG = False


try:
    import yara
    HAVE_YARA = True
except ImportError:
    HAVE_YARA = False


def _invoking_home() -> Path:
    """Home of the real user (resolves SUDO_USER when launched via sudo)."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            import pwd
            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except Exception:
            pass
    return Path.home()


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _atomic_write_json(path: Path, data: Any, mode: int = 0o600):
    """Write JSON atomically (tmp file + os.replace) so a crash or
    power loss never leaves a truncated config/manifest behind."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _path_within(path: str, root: str) -> bool:
    """True if *path* is *root* or lies beneath it (no '/home/ab' vs
    '/home/a' prefix confusion)."""
    try:
        p = os.path.abspath(path)
        r = os.path.abspath(root)
        return os.path.commonpath([p, r]) == r
    except Exception:
        return False


CONFIG_DIR   = Path.home() / ".config" / "oblivion"


CONFIG_FILE  = CONFIG_DIR / "config.json"


IOC_FILE     = CONFIG_DIR / "ioc_hashes.json"


BASELINE_FILE= CONFIG_DIR / "integrity_baseline.json"


LOG_FILE     = CONFIG_DIR / "oblivion.log"


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    BLINK   = "\033[5m"
    UL      = "\033[4m"
    BG_RED  = "\033[41m"
    BG_DARK = "\033[40m"


_ANSI_STRIP = re.compile(r'\033\[[0-9;]*m')


def color(text: str, clr: str) -> str:
    return clr + str(text) + C.RESET


def strip_ansi(s: str) -> str:
    return _ANSI_STRIP.sub('', s)


def banner():
    print(color(r"""
  ██████╗ ██████╗ ██╗     ██╗██╗   ██╗██╗ ██████╗ ███╗   ██╗
 ██╔═══██╗██╔══██╗██║     ██║██║   ██║██║██╔═══██╗████╗  ██║
 ██║   ██║██████╔╝██║     ██║██║   ██║██║██║   ██║██╔██╗ ██║
 ██║   ██║██╔══██╗██║     ██║╚██╗ ██╔╝██║██║   ██║██║╚██╗██║
 ╚██████╔╝██████╔╝███████╗██║ ╚████╔╝ ██║╚██████╔╝██║ ╚████║
  ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝
""", C.RED))
    v_str = f"v{__version__}"
    print(color(f"        Ransomware Shield & Security Guard  {v_str}", C.MAGENTA))
    print(color("        Real-time · Entropy · Burst · Quarantine · Integrity", C.WHITE))
    print()
    print(color("  Developer : ", C.DIM + C.WHITE) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM + C.WHITE) + color("owlsec.org", C.CYAN))
    print(color("─" * 64, C.CYAN))
    print()


def show_help():
    W = 62
    def box_line(content: str = "", lpad: int = 2):
        raw = strip_ansi(content)
        pad = W - lpad - len(raw)
        return color("║", C.CYAN) + " " * lpad + content + " " * max(pad, 0) + color("║", C.CYAN)

    print()
    print(color("╔" + "═" * W + "╗", C.CYAN))
    print(box_line(color(f"  Oblivion v{__version__} — Help & Usage", C.BOLD + C.WHITE), 0))
    print(color("╠" + "═" * W + "╣", C.CYAN))

    sections = [
        ("DESCRIPTION", [
            "Real-time ransomware behavior detection & response.",
            "Requires: pip install watchdog psutil",
            "Optional: pip install yara-python",
        ]),
        ("MODULES", [
            color("[1]", C.RED)     + " Live Guard       — real-time watchdog monitor",
            color("[2]", C.CYAN)    + " Deep Scan        — one-time folder scan",
            color("[3]", C.YELLOW)  + " Process Manager  — inspect/suspend/resume/kill",
            color("[4]", C.MAGENTA) + " Entropy Check    — check file/folder entropy",
            color("[5]", C.ORANGE)  + " Threat Log       — view/export alert history",
            color("[6]", C.WHITE)   + " Quarantine       — view & restore quarantine",
            color("[7]", C.BLUE)    + " Integrity Check  — SHA-256 baseline & verify",
            color("[8]", C.GREEN)   + " Network Monitor  — suspicious connection scan",
            color("[9]", C.CYAN)    + " IOC Manager      — hash/pattern/YARA database",
            color("[S]", C.DIM)     + " Systemd          — install/remove as service",
            color("[X]", C.DIM)     + " Settings         — thresholds, paths, options",
        ]),
        ("DETECTION LOGIC  (2-of-3 flags trigger)", [
            color("Behavior  ", C.YELLOW) + "burst events + unique files ≥ threshold",
            color("Entropy   ", C.ORANGE) + "≥N files with H ≥ cutoff & bad magic",
            color("Indicator ", C.RED)    + "≥10 susp-ext/IOC/YARA hits or ≥3 notes",
        ]),
        ("RESPONSE  (default: monitor-only / dry-run)", [
            "Only procs holding a burst file open for write",
            "are targeted; system/self/PID 1 are protected.",
            "Action: SUSPEND (reversible) or TERMINATE.",
            "Quarantine is a reversible move (manifest).",
        ]),
        ("THREAT LEVELS", [
            color("CRITICAL  ", C.RED + C.BOLD)  + "score ≥ 60 → highest alert",
            color("ELEVATED  ", C.ORANGE)          + "score 30–59 → heightened alert",
            color("LOW       ", C.YELLOW)           + "score < 30  → monitoring only",
            color("SAFE      ", C.GREEN)            + "score = 0   → no threat detected",
        ]),
        ("COMMAND LINE", [
            "--daemon     headless guard (systemd)",
            "--version    print version and exit",
        ]),
        ("CONFIG PERSISTENCE", [
            f"Dir : {CONFIG_DIR}",
            f"Files: {CONFIG_FILE.name}, {IOC_FILE.name},",
            f"       {BASELINE_FILE.name}, {LOG_FILE.name}",
        ]),
    ]

    for title, lines in sections:
        print(box_line(color("┌─ " + title, C.YELLOW + C.BOLD)))
        for line in lines:
            raw = strip_ansi(line)
            if len(raw) > W - 5:            # keep the box intact
                line = raw = "…" + raw[-(W - 6):]
            pad = W - 5 - len(raw)
            print(color("║", C.CYAN) + "  │  " + line + " " * max(pad, 0) + color("║", C.CYAN))
        print(box_line())

    print(color("╚" + "═" * W + "╝", C.CYAN))
    print()


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def pause():
    try:
        input(color("\n  [↩] Press Enter to continue...", C.YELLOW))
    except (EOFError, KeyboardInterrupt):
        print()


def print_header(title: str, subtitle: str = ""):
    print()
    print(color("─" * 64, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    if subtitle:
        print(color("  " + subtitle, C.DIM))
    print(color("─" * 64, C.CYAN))


def section(title: str):
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))


def row(key: str, val: Any, width: int = 26, val_color: str = None):
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))


def ok(msg: str):
    print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))


def err(msg: str):
    print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED))


def warn(msg: str):
    print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))


def nfo(msg: str):
    print("  " + color("[*]", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))


def alert_print(msg: str):
    print("  " + color("[ALERT]", C.RED + C.BOLD) + "  " +
          color(msg, C.ORANGE + C.BOLD))


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        val = input(color("  [»] ", C.YELLOW) +
                    color(f"{label}{hint}: ", C.WHITE)).strip()
    except (EOFError, KeyboardInterrupt):
        return default
    return val if val else default


def _prompt_int(label: str, default: int,
                lo: int = 1, hi: int = 999_999) -> int:
    raw = _prompt(label, str(default))
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        return default


def _prompt_float(label: str, default: float,
                  lo: float = 0.0, hi: float = 8.0) -> float:
    raw = _prompt(label, str(default))
    try:
        return max(lo, min(hi, float(raw)))
    except ValueError:
        return default


def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    try:
        raw = input(color("  [»] ", C.YELLOW) +
                    color(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return default
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")


def _prompt_choice(label: str, choices: List[str],
                   default: str = "") -> str:
    """Choices look like "S=Stop"; returns the key ("S"). Accepts the
    key or the full label, case-insensitive. Falls back to *default*."""
    opts = "/".join(choices)
    keys = {}
    for c in choices:
        k = c.split("=", 1)[0].strip().upper()
        keys[k] = k
        keys[c.upper()] = k
        if "=" in c:
            keys[c.split("=", 1)[1].strip().upper()] = k
    try:
        raw = input(color("  [»] ", C.YELLOW) +
                    color(f"{label} [{opts}]: ", C.WHITE)).strip().upper()
    except (EOFError, KeyboardInterrupt):
        return default.upper()
    return keys.get(raw, default.upper())


def _confirm_typed(action: str, word: str = "YES") -> bool:
    """Strong confirmation for destructive actions: user must type *word*."""
    try:
        raw = input(color("  [!] ", C.RED + C.BOLD) +
                    color(f"{action} — type {word} to confirm: ", C.YELLOW)).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if raw == word:
        return True
    nfo("Not confirmed — aborted.")
    return False


def set_no_color(flag: bool = True) -> None:
    global _NO_COLOR
    _NO_COLOR = flag





import fnmatch
from typing import Dict, List


class OblivionConfig:
    _FIELDS = {
        "watch_paths":        (list,  [str(_invoking_home())]),
        "behavior_window":    (int,   10),
        "burst_threshold":    (int,   120),
        "unique_threshold":   (int,   60),
        "entropy_threshold":  (float, 7.20),
        "high_ent_trigger":   (int,   15),
        "sample_bytes":       (int,   65_536),
        "max_entropy_check":  (int,   200),
        "output_dir":         (str,   str(_invoking_home() / "oblivion_results")),
        "quarantine_dir":     (str,   str(Path.home() / ".oblivion_quarantine")),
        "dry_run":            (bool,  True),    # monitor-only: log, never act
        "auto_kill":          (bool,  False),   # auto-respond to culprits
        "kill_action":        (str,   "suspend"),  # suspend | terminate
        "auto_quarantine":    (bool,  False),
        "yara_rules_path":    (str,   ""),
        "max_hash_mb":        (int,   100),
        "log_limit":          (int,   5_000),
        "alert_cooldown":     (int,   60),
        "syslog_enabled":     (bool,  False),
        "exclude_patterns":   (list,  []),
        "whitelist_procs":    (list,  []),
        "whitelist_paths":    (list,  []),
        "analyzer_interval":  (float, 0.25),
        "deque_maxlen":       (int,   50_000),
        "ioc_check_enabled":  (bool,  True),
        "net_monitor_enabled":(bool,  False),
        "ransom_note_detect": (bool,  True),
    }

    def __init__(self):
        import copy
        for attr, (typ, default) in self._FIELDS.items():
            setattr(self, attr, copy.deepcopy(default))

    # Legacy single-path compat
    @property
    def watch_path(self) -> str:
        return self.watch_paths[0] if self.watch_paths else str(Path.home())

    @watch_path.setter
    def watch_path(self, v: str):
        if self.watch_paths:
            self.watch_paths[0] = v
        else:
            self.watch_paths = [v]

    def is_excluded(self, path: str) -> bool:
        # Never monitor our own state (quarantine moves, logs, configs)
        # — otherwise our own writes would feed the detector.
        if (_path_within(path, self.quarantine_dir) or
                _path_within(path, str(CONFIG_DIR)) or
                _path_within(path, self.output_dir)):
            return True
        for pat in self.exclude_patterns:
            if fnmatch.fnmatch(path, pat):
                return True
        for wp in self.whitelist_paths:
            if _path_within(path, wp):
                return True
        return False

    def is_whitelisted_proc(self, name: str) -> bool:
        nl = (name or "").lower()
        return any(w.lower() == nl or (len(w) >= 4 and w.lower() in nl)
                   for w in self.whitelist_procs if w)

    def to_dict(self) -> Dict:
        d = {}
        for attr in self._FIELDS:
            d[attr] = getattr(self, attr)
        return d

    def from_dict(self, d: Dict):
        for attr, (typ, default) in self._FIELDS.items():
            if attr in d:
                try:
                    val = d[attr]
                    # Basic type coercion
                    if typ == bool and not isinstance(val, bool):
                        val = str(val).lower() in ("true", "1", "yes")
                    elif typ in (int, float) and (
                            isinstance(val, bool) or not isinstance(val, typ)):
                        val = typ(val)
                    elif typ == list:
                        if not isinstance(val, list):
                            continue
                        val = [str(v) for v in val if str(v).strip()]
                    elif typ == str:
                        val = str(val)
                    setattr(self, attr, val)
                except Exception:
                    pass
        if self.kill_action not in ("suspend", "terminate"):
            self.kill_action = "suspend"

    def save(self):
        _atomic_write_json(CONFIG_FILE, self.to_dict())

    def load(self) -> bool:
        if not CONFIG_FILE.exists():
            return False
        try:
            with open(CONFIG_FILE, encoding="utf-8") as f:
                self.from_dict(json.load(f))
            return True
        except Exception:
            return False

    def validate(self) -> List[str]:
        issues = []
        for p in self.watch_paths:
            if not os.path.isdir(p):
                issues.append(f"Watch path not found: {p}")
        if not (0.0 < self.entropy_threshold <= 8.0):
            issues.append("entropy_threshold must be in (0, 8]")
        if self.burst_threshold < 1:
            issues.append("burst_threshold must be ≥ 1")
        if self.behavior_window < 1:
            issues.append("behavior_window must be ≥ 1")
        if self.analyzer_interval <= 0:
            issues.append("analyzer_interval must be > 0")
        if self.kill_action not in ("suspend", "terminate"):
            issues.append("kill_action must be 'suspend' or 'terminate'")
        return issues


_CFG = OblivionConfig()




from typing import Dict, List, Set, Tuple

SUSPICIOUS_EXT: Set[str] = {
    '.locked', '.enc', '.crypt', '.crypto', '.ransom',
    '.crypted', '.encrypted', '.wnry', '.wncry',
    '.locky', '.cerber', '.zepto', '.thor', '.aaa',
    '.micro', '.vvv', '.xxx', '.ttt',
    '.pky', '.ecc', '.ezz', '.exx', '.zzzz',
    '.zzzzz', '.rbk',
    '.decrypt2017', '.darkness', '.oshit',
    '.pays', '.kraken',
    '.lockbit', '.conti', '.ryk', '.ryuk', '.blackcat',
    '.akira', '.royal', '.basta', '.hive', '.clop',
}


NOISY_EXT: Set[str] = {
    '.tmp', '.swp', '.swx', '.part', '.crdownload', '.log', '.lock',
    '.pid', '.~', '.bak~', '.journal', '.sqlite-journal', '.db-journal',
    '.sqlite-wal', '.sqlite-shm', '.ds_store',
}


MAGIC_SIGNATURES: Dict[str, Tuple[bytes, ...]] = {
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
    ".docx": (b"PK\x03\x04",), ".xlsx": (b"PK\x03\x04",),
    ".pptx": (b"PK\x03\x04",), ".odt": (b"PK\x03\x04",),
    ".ods": (b"PK\x03\x04",), ".odp": (b"PK\x03\x04",),
    ".jar": (b"PK\x03\x04",), ".apk": (b"PK\x03\x04",),
    ".epub": (b"PK\x03\x04",),
    ".gz": (b"\x1f\x8b",), ".tgz": (b"\x1f\x8b",),
    ".bz2": (b"BZh",), ".xz": (b"\xfd7zXZ\x00",),
    ".zst": (b"\x28\xb5\x2f\xfd",), ".7z": (b"7z\xbc\xaf\x27\x1c",),
    ".rar": (b"Rar!\x1a\x07",),
    ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
    ".png": (b"\x89PNG\r\n\x1a\n",), ".gif": (b"GIF87a", b"GIF89a"),
    ".webp": (b"RIFF",), ".pdf": (b"%PDF",),
    ".mp3": (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"),
    ".ogg": (b"OggS",), ".flac": (b"fLaC",), ".mkv": (b"\x1a\x45\xdf\xa3",),
    ".webm": (b"\x1a\x45\xdf\xa3",), ".deb": (b"!<arch>",),
    ".rpm": (b"\xed\xab\xee\xdb",), ".iso": (b"\x00", b"CD001"),
}


FTYP_EXT: Set[str] = {".mp4", ".m4a", ".m4v", ".mov", ".heic", ".avif", ".3gp"}


PROTECTED_PROCS: Set[str] = {
    "systemd", "init", "kthreadd", "systemd-journald", "systemd-logind",
    "systemd-udevd", "dbus-daemon", "dbus-broker", "sshd", "login",
    "agetty", "xorg", "xwayland", "gnome-shell", "plasmashell", "kwin_x11",
    "kwin_wayland", "xfwm4", "lightdm", "gdm", "gdm3", "sddm",
    "networkmanager", "wpa_supplicant", "polkitd", "udisksd", "cron",
    "rsyslogd", "auditd", "cryptsetup", "kcryptd", "dmcrypt_write",
    "gpg-agent", "ssh-agent", "sudo", "su", "pkexec", "tmux", "screen",
    "oblivion", "apt", "apt-get", "dpkg", "pipewire", "pulseaudio",
}


KILL_KEYWORDS: List[str] = [
    "ransom", "encrypt", "locker", "crypt",
    "wanna", "wcry", "ryuk", "maze", "conti",
    "blackcat", "alphv", "lockbit", "hive",
    "revil", "sodinokibi", "darkside", "clop",
]


SUSPICIOUS_PORTS: Set[int] = {
    4444, 4445, 1337, 31337, 9001,
    9030, 9050, 9051,  # Tor
    6667, 6668, 6669,  # IRC C2
}


SUSPICIOUS_NET_KEYWORDS: List[str] = [
    "onion", "tor2web", ".bit", "pastebin",
]


RANSOM_NOTE_NAMES: List[str] = [
    "READ_ME", "HOW_TO_DECRYPT", "DECRYPT_INSTRUCTIONS",
    "YOUR_FILES_ARE_ENCRYPTED", "RECOVERY", "RESTORE",
    "!!!HELP_FILES!!!", "HELP_DECRYPT", "_HELP_RECOVER",
    "HOW_TO_RECOVER", "HOW_DECRYPT", "DECRYPT_MY_FILES",
]




import hashlib
import math
from collections import Counter
from typing import Optional, Tuple


def shannon_entropy(data: bytes) -> float:
    """Fast Shannon entropy via bytearray frequency count."""
    if not data:
        return 0.0
    n   = len(data)
    freq = Counter(data)
    ent  = 0.0
    for c in freq.values():
        p    = c / n
        ent -= p * math.log2(p)
    return ent


def file_entropy(path: str, sample: int = 65_536) -> float:
    try:
        with open(path, "rb") as f:
            return shannon_entropy(f.read(sample))
    except Exception:
        return 0.0


def header_matches_ext(path: str, head: Optional[bytes] = None) -> bool:
    """True if the file header is a valid signature for its extension
    (i.e. naturally compressed media/archive, NOT encrypted)."""
    ext = get_ext(path)
    if ext not in MAGIC_SIGNATURES and ext not in FTYP_EXT:
        return False
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(16)
        except Exception:
            return False
    if ext in FTYP_EXT:
        return len(head) >= 8 and head[4:8] == b"ftyp"
    return any(head.startswith(sig) for sig in MAGIC_SIGNATURES[ext])


def file_entropy_suspicious(path: str, threshold: float,
                            sample: int = 65_536) -> Tuple[bool, float]:
    """Return (is_suspicious, entropy). High entropy only counts when the
    header does not match a known compressed format for the extension."""
    try:
        with open(path, "rb") as f:
            data = f.read(sample)
    except Exception:
        return False, 0.0
    ent = shannon_entropy(data)
    if ent < threshold:
        return False, ent
    if header_matches_ext(path, data[:16]):
        return False, ent
    return True, ent


def file_sha256(path: str, chunk: int = 131_072,
                max_bytes: Optional[int] = None) -> Optional[str]:
    try:
        if max_bytes is not None and os.path.getsize(path) > max_bytes:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                buf = f.read(chunk)
                if not buf:
                    break
                h.update(buf)
        return h.hexdigest()
    except Exception:
        return None


def get_ext(path: str) -> str:
    try:
        return os.path.splitext(path)[1].lower()
    except Exception:
        return ""




from collections import deque
from queue import Empty, Queue
from typing import Any, Dict, List, Optional, Set, Tuple


class GuardEngine:

    def __init__(self, cfg: OblivionConfig, alert_log: AlertLog,
                 echo: bool = True):
        self.cfg          = cfg
        self.alert_log    = alert_log
        self.echo         = echo
        self._observers: List[Any] = []
        self._stop_evt    = threading.Event()
        self._anal_thread: Optional[threading.Thread] = None
        self._lock        = threading.Lock()
        self.running      = False
        self.dropped      = 0
        self._last_alert_ts: float = 0.0
        self._last_score_log: Tuple[float, str] = (0.0, "")
        self.event_queue: Queue = Queue(maxsize=100_000)
        self.recent_events: deque = deque(maxlen=cfg.deque_maxlen)
        # (mtime_ns, size) → cached verdicts so we don't re-read files
        # every analyzer tick.
        self._ent_cache:  Dict[str, Tuple[int, int, bool]] = {}
        self._hash_cache: Dict[str, Tuple[int, int, bool]] = {}
        self.stats: Dict[str, Any] = {
            "events": 0, "unique": 0, "hi_ent": 0,
            "susp_ext": 0, "ransom_notes": 0, "ioc": 0,
            "killed": 0, "quarantined": 0, "score": 0,
            "detections": 0, "start_time": None,
        }

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            d = dict(self.stats)
        d["dropped"] = self.dropped
        return d

    def _log(self, msg: str, level: str = "info"):
        if not self.alert_log.add(level, msg):
            return                       # rate-limited: don't flood the TTY
        if not self.echo:
            return
        ts  = datetime.now().strftime("%H:%M:%S")
        lc  = {
            "ok":       C.GREEN,
            "info":     C.CYAN,
            "warn":     C.YELLOW,
            "elevated": C.ORANGE,
            "critical": C.RED + C.BOLD,
            "dim":      C.DIM,
        }.get(level, C.WHITE)
        print(f"\r\033[K  {color(f'[{ts}]', C.DIM)}  "
              f"{color(msg[:100], lc)}", flush=True)

    def start(self) -> bool:
        if self.running:
            warn("Guard already running."); return False
        if not HAVE_WATCHDOG:
            err("watchdog not installed — pip install watchdog")
            return False

        issues = self.cfg.validate()
        for iss in issues:
            err(iss)
        if issues:
            return False

        self._stop_evt.clear()
        self._observers.clear()
        self.recent_events.clear()
        while True:
            try:
                self.event_queue.get_nowait()
            except Empty:
                break

        handler = RansomHandler(self)
        for watch_path in self.cfg.watch_paths:
            if not os.path.isdir(watch_path):
                err(f"Skip (not a dir): {watch_path}")
                continue
            try:
                obs = Observer()
                obs.schedule(handler, path=watch_path, recursive=True)
                obs.daemon = True
                obs.start()
                self._observers.append(obs)
            except OSError as exc:
                err(f"Cannot watch {watch_path}: {exc}")
                if getattr(exc, "errno", None) == 28:
                    nfo("inotify watch limit reached — raise it with: "
                        "sysctl fs.inotify.max_user_watches=524288")
            except Exception as exc:
                err(f"Cannot watch {watch_path}: {exc}")

        if not self._observers:
            err("No valid watch paths — aborting."); return False

        with self._lock:
            self.stats.update({"events": 0, "unique": 0, "hi_ent": 0,
                               "susp_ext": 0, "ransom_notes": 0, "ioc": 0,
                               "score": 0, "start_time": now_str()})
        self.dropped = 0
        self.running = True
        self._anal_thread = threading.Thread(
            target=self._analyzer_loop, daemon=True, name="oblivion-analyzer")
        self._anal_thread.start()
        mode = ("MONITOR-ONLY (dry-run)" if self.cfg.dry_run else
                f"ACTIVE RESPONSE (auto_kill={self.cfg.auto_kill}/"
                f"{self.cfg.kill_action}, auto_quarantine={self.cfg.auto_quarantine})")
        self.alert_log.add("info",
            f"Guard started on {len(self._observers)} path(s) — {mode}",
            skip_rate=True)
        return True

    def stop(self):
        if not self.running and not self._observers:
            return
        self.running = False
        self._stop_evt.set()
        for obs in self._observers:
            try:
                obs.stop()
            except Exception:
                pass
        for obs in self._observers:
            try:
                obs.join(timeout=3)
            except Exception:
                pass
        self._observers.clear()
        t = self._anal_thread
        if t and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=5)
        self._anal_thread = None
        self.alert_log.add("info", "Guard stopped.", skip_rate=True)

    # ── cached per-file checks ────────────────────────────────
    @staticmethod
    def _sig(p: str) -> Optional[Tuple[int, int]]:
        try:
            st = os.stat(p)
            import stat as _st
            if not _st.S_ISREG(st.st_mode):
                return None
            return st.st_mtime_ns, st.st_size
        except Exception:
            return None

    def _is_hi_entropy(self, p: str) -> Optional[bool]:
        sig = self._sig(p)
        if sig is None or sig[1] < 2048:
            return None
        c = self._ent_cache.get(p)
        if c and c[:2] == sig:
            return c[2]
        susp, _ = file_entropy_suspicious(p, self.cfg.entropy_threshold,
                                          self.cfg.sample_bytes)
        if len(self._ent_cache) > 50_000:
            self._ent_cache.clear()
        self._ent_cache[p] = (sig[0], sig[1], susp)
        return susp

    def _is_ioc(self, p: str) -> bool:
        sig = self._sig(p)
        if sig is None:
            return False
        c = self._hash_cache.get(p)
        if c and c[:2] == sig:
            return c[2]
        maxb = self.cfg.max_hash_mb * 1_048_576
        hit = False
        sha = file_sha256(p, max_bytes=maxb) if self.cfg.ioc_check_enabled else None
        if sha:
            label = _IOC_DB.check_hash(sha)
            if label:
                hit = True
                self._log(f"IOC HASH MATCH: {p}  [{label}] sha256={sha[:16]}…",
                          "critical")
        if _YARA.ready:
            rules = _YARA.match(p, maxb)
            if rules:
                hit = True
                self._log(f"YARA MATCH: {p}  rules={','.join(rules[:5])}",
                          "critical")
        if len(self._hash_cache) > 50_000:
            self._hash_cache.clear()
        self._hash_cache[p] = (sig[0], sig[1], hit)
        return hit

    def _analyzer_loop(self):
        while not self._stop_evt.is_set():
            try:
                self._tick()
            except Exception as exc:      # never let the guard die silently
                self._log(f"Analyzer error: {exc}", "warn")
            self._stop_evt.wait(max(0.05, self.cfg.analyzer_interval))

    def _tick(self):
        cfg = self.cfg
        for _ in range(5_000):
            try:
                item = self.event_queue.get_nowait()
            except Empty:
                break
            with self._lock:
                self.recent_events.append(item)

        now = time.time()
        with self._lock:
            while (self.recent_events and
                   now - self.recent_events[0][0] > cfg.behavior_window):
                self.recent_events.popleft()
            ev_snapshot = list(self.recent_events)

        if not ev_snapshot:
            with self._lock:
                self.stats.update({"events": 0, "unique": 0, "hi_ent": 0,
                                   "susp_ext": 0, "ransom_notes": 0,
                                   "ioc": 0, "score": 0})
            return

        uniq_files: Set[str] = {p for _, _, p in ev_snapshot}
        live_files = [p for p in uniq_files if os.path.isfile(p)]
        ev_count = len(ev_snapshot)

        hi_ent = checked = 0
        for p in live_files[:cfg.max_entropy_check]:
            v = self._is_hi_entropy(p)
            if v is None:
                continue
            checked += 1
            if v:
                hi_ent += 1

        susp_hits = sum(1 for p in uniq_files if get_ext(p) in SUSPICIOUS_EXT)
        ransom_notes = (sum(1 for p in uniq_files
                            if _IOC_DB.check_path(p) is not None)
                        if cfg.ransom_note_detect else 0)

        ioc_hits = 0
        if cfg.ioc_check_enabled or _YARA.ready:
            for p in live_files[:50]:
                if self._is_ioc(p):
                    ioc_hits += 1

        score = threat_score(ev_count, len(uniq_files), hi_ent,
                             susp_hits + ioc_hits, ransom_notes, cfg)
        with self._lock:
            self.stats.update({
                "events": ev_count, "unique": len(uniq_files),
                "hi_ent": hi_ent, "susp_ext": susp_hits,
                "ransom_notes": ransom_notes, "ioc": ioc_hits,
                "score": score,
            })

        lv, _ = threat_level(score)
        last_t, last_lv = self._last_score_log
        if score > 0 and (lv != last_lv or now - last_t >= 5):
            self._last_score_log = (now, lv)
            self._log(
                f"[SCORE {score:3d} {lv}] events={ev_count} "
                f"unique={len(uniq_files)} hi_ent={hi_ent}/{checked} "
                f"susp={susp_hits} ioc={ioc_hits} notes={ransom_notes}",
                "critical" if score >= 60 else
                "elevated" if score >= 30 else "warn")
        elif score == 0:
            self._last_score_log = (0.0, "")

        _, _, _, triggered = detection_flags(
            ev_count, len(uniq_files), hi_ent, susp_hits + ioc_hits,
            cfg, ransom_notes)

        if triggered and (now - self._last_alert_ts) >= cfg.alert_cooldown:
            self._last_alert_ts = now
            with self._lock:
                self.stats["detections"] += 1
            self._containment(ev_count, len(uniq_files), hi_ent, checked,
                              susp_hits, ransom_notes, set(uniq_files))

    def _containment(self, ev_count: int, uniq_count: int,
                     hi_ent: int, checked: int, susp_hits: int,
                     ransom_notes: int, files: Set[str]):
        self._log(
            f"⚠ RANSOMWARE-LIKE BEHAVIOR DETECTED  "
            f"events={ev_count} unique={uniq_count} "
            f"hi_ent={hi_ent}/{checked} susp_ext={susp_hits} "
            f"notes={ransom_notes}", "critical")
        self.respond(files, automatic=True)

    def respond(self, files: Optional[Set[str]] = None,
                automatic: bool = False, force_act: bool = False) -> int:
        """Identify culprits (processes writing to the burst files) and
        act on them according to config. In dry-run only reports.
        Returns number of processes acted upon."""
        if files is None:
            with self._lock:
                files = {p for _, _, p in self.recent_events}
        culprits = find_write_culprits(files) if HAVE_PSUTIL else {}
        if not HAVE_PSUTIL:
            self._log("psutil not installed — cannot attribute/contain processes.", "warn")
        if not culprits:
            self._log("No process currently holds the burst files open "
                      "for writing (attacker may have finished/exited).", "warn")
        for pid, (name, hits, exact) in culprits.items():
            tag = "CULPRIT" if exact else "POSSIBLE (same dir, not acted on)"
            self._log(f"{tag}: PID={pid} {name}  writing {len(hits)} file(s) "
                      f"e.g. {hits[0]}", "critical" if exact else "elevated")

        act = (force_act or (self.cfg.auto_kill and not self.cfg.dry_run))
        acted = 0
        action = self.cfg.kill_action
        for pid, (name, _, exact) in culprits.items():
            if not exact:
                continue
            if not act:
                self._log(f"[DRY-RUN] would {action} PID={pid} ({name})", "elevated")
                continue
            ok_flag, msg = act_on_process(pid, action)
            self._log(("" if ok_flag else "Response skipped: ") + msg,
                      "critical" if ok_flag else "warn")
            if ok_flag:
                acted += 1
        with self._lock:
            self.stats["killed"] += acted

        if automatic and self.cfg.auto_quarantine:
            q = _get_quarantine()
            targets = [fp for fp in files if os.path.isfile(fp) and
                       (get_ext(fp) in SUSPICIOUS_EXT or
                        self._hash_cache.get(fp, (0, 0, False))[2])]
            if self.cfg.dry_run:
                if targets:
                    self._log(f"[DRY-RUN] would quarantine {len(targets)} file(s).",
                              "elevated")
            else:
                count = sum(1 for fp in targets
                            if q.quarantine(fp, reason="auto-containment"))
                with self._lock:
                    self.stats["quarantined"] += count
                if count:
                    self._log(f"Auto-quarantined {count} file(s) "
                              f"(restore via menu [6]).", "critical")
        if action == "suspend" and acted:
            self._log("Suspended processes can be resumed from Process "
                      "Manager [3] if this was a false positive.", "info")
        return acted




from typing import Dict, List, Optional, Tuple


class IOCDatabase:
    """Hash-based and filename-pattern IOC store with persistence."""

    def __init__(self):
        self._lock    = threading.Lock()
        self._hashes: Dict[str, str]  = {}   # sha256 → label
        self._patterns: List[str]     = []   # fnmatch patterns
        self.load()

    def add_hash(self, sha256: str, label: str = ""):
        with self._lock:
            self._hashes[sha256.lower()] = label or sha256[:16]

    def remove_hash(self, sha256: str) -> bool:
        with self._lock:
            return self._hashes.pop(sha256.lower(), None) is not None

    def add_pattern(self, pat: str):
        with self._lock:
            if pat not in self._patterns:
                self._patterns.append(pat)

    def remove_pattern(self, pat: str) -> bool:
        with self._lock:
            try:
                self._patterns.remove(pat)
                return True
            except ValueError:
                return False

    def check_hash(self, sha256: str) -> Optional[str]:
        with self._lock:
            return self._hashes.get(sha256.lower())

    def check_path(self, path: str) -> Optional[str]:
        name = os.path.basename(path).upper()
        with self._lock:
            for pat in self._patterns:
                if fnmatch.fnmatch(name, pat.upper()):
                    return pat
            for rnn in RANSOM_NOTE_NAMES:
                if rnn in name:
                    return f"ransom-note:{rnn}"
        return None

    def stats(self) -> Tuple[int, int]:
        with self._lock:
            return len(self._hashes), len(self._patterns)

    def all_hashes(self) -> Dict[str, str]:
        with self._lock:
            return dict(self._hashes)

    def all_patterns(self) -> List[str]:
        with self._lock:
            return list(self._patterns)

    def save(self):
        with self._lock:
            data = {"hashes": dict(self._hashes),
                    "patterns": list(self._patterns)}
        _atomic_write_json(IOC_FILE, data)

    def load(self):
        if not IOC_FILE.exists():
            return
        try:
            with open(IOC_FILE, encoding="utf-8") as f:
                data = json.load(f)
            hashes = data.get("hashes", {}) if isinstance(data, dict) else {}
            pats   = data.get("patterns", []) if isinstance(data, dict) else []
            with self._lock:
                self._hashes = {str(k).lower(): str(v)
                                for k, v in hashes.items()
                                if SHA256_RE.match(str(k))}
                self._patterns = [str(p) for p in pats if str(p).strip()]
        except Exception:
            pass

    def import_file(self, path: str) -> Tuple[int, int]:
        """Import hashes from a text/CSV file (one per line, optional
        ',label'). Returns (added, skipped)."""
        added = skipped = 0
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = re.split(r"[,;\s]+", line, maxsplit=1)
                sha = parts[0].lower()
                if SHA256_RE.match(sha):
                    self.add_hash(sha, parts[1].strip() if len(parts) > 1 else "")
                    added += 1
                else:
                    skipped += 1
        return added, skipped


SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


_IOC_DB = IOCDatabase()


class YaraEngine:
    """Compiles a .yar file or a directory of rules once, caches it."""

    def __init__(self):
        self._lock  = threading.Lock()
        self._rules = None
        self._src   = ""
        self.error  = ""

    def load(self, path: str) -> bool:
        self.error = ""
        if not HAVE_YARA:
            self.error = "yara-python not installed"
            return False
        if not path:
            with self._lock:
                self._rules, self._src = None, ""
            return False
        try:
            if os.path.isdir(path):
                files = {}
                for root, _, names in os.walk(path):
                    for n in names:
                        if n.lower().endswith((".yar", ".yara")):
                            fp = os.path.join(root, n)
                            files[fp] = fp
                if not files:
                    self.error = "no .yar/.yara files found"
                    return False
                rules = yara.compile(filepaths=files)
            elif os.path.isfile(path):
                rules = yara.compile(filepath=path)
            else:
                self.error = "path not found"
                return False
            with self._lock:
                self._rules, self._src = rules, path
            return True
        except Exception as exc:
            self.error = str(exc)
            return False

    @property
    def ready(self) -> bool:
        return self._rules is not None

    def match(self, path: str, max_bytes: int) -> List[str]:
        rules = self._rules
        if rules is None:
            return []
        try:
            if os.path.getsize(path) > max_bytes:
                return []
            return [m.rule for m in rules.match(path, timeout=10)]
        except Exception:
            return []


_YARA = YaraEngine()



from typing import Any, Dict, Optional


def scan_network() -> Dict[str, Any]:
    """Scan active connections for suspicious indicators."""
    result: Dict[str, Any] = {
        "suspicious_ports": [],
        "all_foreign": [],
        "error": "",
    }
    if not HAVE_PSUTIL:
        result["error"] = "psutil not installed"
        return result
    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        result["error"] = "access denied — run as root to see all connections"
        return result
    except Exception as exc:
        result["error"] = str(exc)
        return result

    names: Dict[int, str] = {}
    def pname(pid):
        if not pid:
            return "?"
        if pid not in names:
            try:
                names[pid] = psutil.Process(pid).name()
            except Exception:
                names[pid] = "?"
        return names[pid]

    for c in conns:
        try:
            raddr = c.raddr
            if not raddr:
                continue
            entry = {
                "pid":    c.pid,
                "name":   pname(c.pid),
                "status": c.status,
                "lport":  c.laddr.port if c.laddr else None,
                "rip":    raddr.ip,
                "rport":  raddr.port,
            }
            result["all_foreign"].append(entry)
            if raddr.port in SUSPICIOUS_PORTS or (
                    c.laddr and c.laddr.port in SUSPICIOUS_PORTS):
                result["suspicious_ports"].append(entry)
        except Exception:
            pass

    try:
        net_io = psutil.net_io_counters(pernic=False)
        if net_io:
            result["host_bytes_sent"] = net_io.bytes_sent
            result["host_bytes_recv"] = net_io.bytes_recv
    except Exception:
        pass
    return result


_ENGINE: Optional[GuardEngine] = None


def _get_engine() -> GuardEngine:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = GuardEngine(_CFG, _ALERT_LOG)
    return _ENGINE




from typing import Dict, List, Optional, Set, Tuple


def _protected_pids() -> Set[int]:
    """PID 0/1/2, ourselves and our whole ancestor chain (terminal,
    sudo, shell, launcher) are never touched."""
    pids = {0, 1, 2, os.getpid()}
    if HAVE_PSUTIL:
        try:
            for par in psutil.Process(os.getpid()).parents():
                pids.add(par.pid)
        except Exception:
            pass
    return pids


def proc_protection_reason(proc) -> Optional[str]:
    """Return why *proc* must not be suspended/killed, or None if allowed."""
    if not HAVE_PSUTIL:
        return "psutil unavailable"
    try:
        if proc.pid in _protected_pids():
            return "self / ancestor / init"
        name = (proc.name() or "").lower()
        if name in PROTECTED_PROCS:
            return f"protected system process ({name})"
        if _CFG.is_whitelisted_proc(name):
            return "whitelisted by user"
        if proc.ppid() == 2:
            return "kernel thread"
    except psutil.NoSuchProcess:
        return "process exited"
    except Exception as exc:
        return f"cannot inspect ({exc})"
    return None


def act_on_process(pid: int, action: str, force: bool = False) -> Tuple[bool, str]:
    """action: suspend | resume | terminate. Protected processes are
    refused unless force=True (only used for explicit manual 'resume')."""
    if not HAVE_PSUTIL:
        return False, "psutil not installed"
    try:
        proc = psutil.Process(pid)
        name = proc.name()
    except psutil.NoSuchProcess:
        return False, f"PID {pid} does not exist"
    except Exception as exc:
        return False, str(exc)
    if action != "resume" and not force:
        why = proc_protection_reason(proc)
        if why:
            return False, f"refused PID {pid} ({name}): {why}"
    try:
        if action == "suspend":
            proc.suspend()
        elif action == "resume":
            proc.resume()
        elif action == "terminate":
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except psutil.TimeoutExpired:
                proc.kill()
        else:
            return False, f"unknown action {action}"
    except psutil.NoSuchProcess:
        return False, f"PID {pid} exited"
    except psutil.AccessDenied:
        return False, f"access denied for PID {pid} ({name}) — run as root"
    except Exception as exc:
        return False, f"{action} failed for PID {pid}: {exc}"
    _ALERT_LOG.add("critical", f"[PROC] {action.upper()} PID={pid} name={name}",
                   skip_rate=True)
    return True, f"{action} PID={pid} ({name})"


def find_write_culprits(files: Set[str]) -> Dict[int, Tuple[str, List[str], bool]]:
    """Attribute burst activity to processes holding files open for writing.
    Returns pid → (name, paths, exact). exact=True means the process has one
    of the burst files themselves open (strong evidence); False means only a
    file in the same directory (weak — reported, never auto-acted on)."""
    result: Dict[int, Tuple[str, List[str], bool]] = {}
    if not HAVE_PSUTIL or not files:
        return result
    dirs = {os.path.dirname(p) for p in files}
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            if proc.pid == os.getpid():
                continue
            hits = []
            exact = False
            for of in proc.open_files():
                mode = getattr(of, "mode", None)
                if mode == "r":
                    continue
                if of.path in files:
                    hits.append(of.path)
                    exact = True
                elif os.path.dirname(of.path) in dirs:
                    hits.append(of.path)
            if hits:
                result[proc.pid] = (proc.info.get("name") or "?", hits, exact)
        except (psutil.NoSuchProcess, psutil.AccessDenied,
                psutil.ZombieProcess):
            continue
        except Exception:
            continue
    return result


def keyword_suspects() -> List[Tuple[int, str, str]]:
    """Processes whose name matches a ransomware-family keyword. Used for
    review only — names are trivially spoofable and keywords such as
    'crypt' match legitimate tools, so these are never auto-killed."""
    out = []
    if not HAVE_PSUTIL:
        return out
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "")
            nl = name.lower()
            if any(k in nl for k in KILL_KEYWORDS) and not _CFG.is_whitelisted_proc(nl):
                out.append((proc.pid, name, proc_protection_reason(proc) or ""))
        except Exception:
            continue
    return out



import shutil


QUARANTINE_FORBIDDEN_ROOTS: Tuple[str, ...] = (
    "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/usr",
    "/etc", "/boot", "/proc", "/sys", "/dev", "/run", "/var/lib/dpkg",
    "/var/lib/apt", "/snap",
)


class QuarantineManager:
    """Reversibly move suspicious files into a root-only quarantine dir.

    Safety rules:
      * regular files only — never directories, symlinks, devices;
      * never from system roots or from the quarantine dir itself;
      * unique destination names (no silent overwrite);
      * original mode preserved in the manifest, file neutered to 0400;
      * restore never overwrites an existing file.
    Entries are addressed by a stable id, not a list index, so concurrent
    quarantine/restore can't act on the wrong file.
    """

    def __init__(self, qdir: str):
        self.qdir = Path(qdir).expanduser().resolve()
        self._lock = threading.Lock()
        self._manifest_path = self.qdir / "manifest.json"
        self._manifest: List[Dict] = []
        self._load_manifest()

    def _load_manifest(self):
        if self._manifest_path.exists():
            try:
                with open(self._manifest_path, encoding="utf-8") as f:
                    data = json.load(f)
                self._manifest = [e for e in data if isinstance(e, dict)
                                  and "original" in e and "quarantine" in e]
            except Exception:
                self._manifest = []
        for i, e in enumerate(self._manifest):
            e.setdefault("id", f"legacy{i}")

    def _save_manifest(self):
        _atomic_write_json(self._manifest_path, self._manifest)

    def _ensure_dir(self):
        self.qdir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.qdir, 0o700)
        except OSError:
            pass

    def check_safe(self, src: str) -> Optional[str]:
        """Return a reason string if *src* must NOT be quarantined."""
        try:
            if os.path.islink(src):
                return "symlink"
            if not os.path.isfile(src):
                return "not a regular file"
            real = os.path.realpath(src)
        except Exception as exc:
            return str(exc)
        if _path_within(real, str(self.qdir)):
            return "already in quarantine"
        if _path_within(real, str(CONFIG_DIR)):
            return "Oblivion state file"
        for root in QUARANTINE_FORBIDDEN_ROOTS:
            if _path_within(real, root):
                return f"protected system path ({root})"
        return None

    def quarantine(self, src: str, reason: str = "") -> Optional[str]:
        """Move file to quarantine. Returns quarantine path or None."""
        why = self.check_safe(src)
        if why:
            _ALERT_LOG.add("warn", f"Quarantine refused for {src}: {why}")
            return None
        src_path = Path(os.path.abspath(src))
        try:
            self._ensure_dir()
            st      = src_path.stat()
            sha256  = file_sha256(str(src_path)) or "unknown"
            qid     = f"{ts_compact()}_{os.getpid()}_{threading.get_ident() % 100000}_{len(self._manifest)}"
            safe    = re.sub(r"[^A-Za-z0-9._-]", "_", src_path.name)[:80]
            dst     = self.qdir / f"{qid}_{safe}.quar"
            n = 0
            while dst.exists():
                n += 1
                dst = self.qdir / f"{qid}_{n}_{safe}.quar"
            shutil.move(str(src_path), str(dst))
            try:
                os.chmod(dst, 0o400)
            except OSError:
                pass
            entry = {
                "id":         qid if n == 0 else f"{qid}_{n}",
                "ts":         now_str(),
                "original":   str(src_path),
                "quarantine": str(dst),
                "sha256":     sha256,
                "size":       st.st_size,
                "mode":       st.st_mode & 0o7777,
                "uid":        st.st_uid,
                "gid":        st.st_gid,
                "reason":     reason,
            }
            with self._lock:
                self._manifest.append(entry)
                self._save_manifest()
            _ALERT_LOG.add("critical",
                f"[QUARANTINE] {src_path} → {dst.name}  reason={reason}",
                skip_rate=True)
            return str(dst)
        except Exception as exc:
            _ALERT_LOG.add("warn", f"Quarantine failed for {src}: {exc}")
            return None

    def _find(self, qid: str) -> Optional[Dict]:
        for e in self._manifest:
            if e.get("id") == qid:
                return e
        return None

    def restore(self, qid: str) -> Tuple[bool, str]:
        """Restore a quarantined file. Never overwrites an existing file:
        if the original path is taken, restores as <name>.restored[N]."""
        with self._lock:
            entry = self._find(qid)
            if entry is None:
                return False, "no such entry"
            qpath = entry["quarantine"]
            orig  = Path(entry["original"])
            if not os.path.isfile(qpath):
                return False, f"quarantined file missing: {qpath}"
            dst = orig
            n = 0
            while os.path.lexists(dst):
                n += 1
                dst = orig.with_name(orig.name + (".restored" if n == 1
                                                  else f".restored{n}"))
            try:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(qpath, str(dst))
                try:
                    os.chmod(dst, int(entry.get("mode", 0o644)))
                    if is_root() and "uid" in entry:
                        os.chown(dst, int(entry["uid"]), int(entry["gid"]))
                except OSError:
                    pass
                self._manifest.remove(entry)
                self._save_manifest()
            except Exception as exc:
                _ALERT_LOG.add("warn", f"Restore failed: {exc}")
                return False, str(exc)
        _ALERT_LOG.add("info", f"[RESTORE] {dst}", skip_rate=True)
        return True, str(dst)

    def delete(self, qid: str) -> bool:
        """Permanently delete a quarantined file (irreversible)."""
        with self._lock:
            entry = self._find(qid)
            if entry is None:
                return False
            qpath = Path(entry["quarantine"])
            if not _path_within(str(qpath), str(self.qdir)):
                # Corrupt/hostile manifest — never delete outside qdir.
                _ALERT_LOG.add("warn", f"Refusing delete outside quarantine: {qpath}")
                return False
            try:
                qpath.unlink(missing_ok=True)
                self._manifest.remove(entry)
                self._save_manifest()
            except Exception as exc:
                _ALERT_LOG.add("warn", f"Delete failed: {exc}")
                return False
        _ALERT_LOG.add("warn", f"[QUARANTINE-DELETE] {entry['original']}",
                       skip_rate=True)
        return True

    def all(self) -> List[Dict]:
        with self._lock:
            return [dict(e) for e in self._manifest]


_QUARANTINE: Optional[QuarantineManager] = None


def _get_quarantine() -> QuarantineManager:
    global _QUARANTINE
    if _QUARANTINE is None:
        _QUARANTINE = QuarantineManager(_CFG.quarantine_dir)
    return _QUARANTINE




from typing import Tuple


def threat_score(ev_count: int, uniq_count: int,
                 hi_ent: int, susp_hits: int,
                 ransom_notes: int,
                 cfg: OblivionConfig) -> int:
    raw = (
        (ev_count    / max(cfg.burst_threshold,  1)) * 25 +
        (uniq_count  / max(cfg.unique_threshold, 1)) * 20 +
        (hi_ent      / max(cfg.high_ent_trigger, 1)) * 25 +
        (susp_hits   / max(10, 1))                   * 20 +
        (ransom_notes * 10)
    )
    return min(100, int(raw))


def threat_level(score: int) -> Tuple[str, str]:
    if score >= 60: return "CRITICAL", C.RED + C.BOLD
    if score >= 30: return "ELEVATED", C.ORANGE
    if score >   0: return "LOW",      C.YELLOW
    return "SAFE", C.GREEN


def detection_flags(ev_count: int, uniq_count: int,
                    hi_ent: int, indicator_hits: int,
                    cfg: OblivionConfig,
                    ransom_notes: int = 0) -> Tuple[bool, bool, bool, bool]:
    """2-of-3 rule. indicator_hits = suspicious-ext + IOC + YARA hits."""
    behavior  = (ev_count   >= cfg.burst_threshold and
                 uniq_count >= cfg.unique_threshold)
    entropy   = hi_ent >= cfg.high_ent_trigger
    ext_flag  = indicator_hits >= 10 or ransom_notes >= 3
    triggered = (int(behavior) + int(entropy) + int(ext_flag)) >= 2
    return behavior, entropy, ext_flag, triggered






class RansomHandler(FileSystemEventHandler if HAVE_WATCHDOG else object):

    def __init__(self, engine: "GuardEngine"):
        if HAVE_WATCHDOG:
            super().__init__()
        self._engine = engine
        self._cfg    = engine.cfg

    def _push(self, etype: str, path: str):
        if not path:
            return
        if isinstance(path, bytes):
            path = os.fsdecode(path)
        if self._cfg.is_excluded(path):
            return
        ext = get_ext(path)
        if ext in NOISY_EXT:
            return
        try:
            self._engine.event_queue.put_nowait((time.time(), etype, path))
        except Exception:
            self._engine.dropped += 1   # queue full: never block watchdog
            return
        if ext in SUSPICIOUS_EXT and etype in ("created", "moved_to"):
            self._engine._log(
                f"SUSPICIOUS EXT: {os.path.basename(path)}  [{ext}]",
                "critical")
        if self._cfg.ransom_note_detect and etype in ("created", "moved_to"):
            ioc = _IOC_DB.check_path(path)
            if ioc:
                self._engine._log(
                    f"IOC MATCH (path): {os.path.basename(path)}  [{ioc}]",
                    "critical")

    def on_modified(self, event):
        if not event.is_directory:
            self._push("modified", event.src_path)

    def on_created(self, event):
        if not event.is_directory:
            self._push("created", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._push("deleted", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._push("moved_from", event.src_path)
            self._push("moved_to",   getattr(event, "dest_path", "") or "")
