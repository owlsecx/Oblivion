from __future__ import annotations

from .engine import set_aside
from .engine import regular_files
import json
import os
import threading
from typing import Dict, List, Set

from .engine import BASELINE_FILE, _atomic_write_json, _path_within
from .engine import NOISY_EXT
from .engine import file_sha256, get_ext

class IntegrityMonitor:
    """Create and verify SHA-256 file baselines."""

    def __init__(self):
        self._lock = threading.Lock()
        self._baseline: Dict[str, Dict] = {}
        self.error = ""
        self.unread: List[str] = []         # of the last run
        self.left_out = 0
        self.compared = 0
        self._load()

    def _load(self):
        if BASELINE_FILE.exists():
            try:
                with open(BASELINE_FILE, encoding="utf-8") as f:
                    data = json.load(f)
                if not isinstance(data, dict) or not all(isinstance(v, dict) for v in data.values()):
                    raise ValueError("not a baseline")
                self._baseline = data
            except (OSError, ValueError) as exc:
                self.error = f"baseline not read: {set_aside(BASELINE_FILE, exc)}"

    def _save(self):
        _atomic_write_json(BASELINE_FILE, self._baseline)

    def create_baseline(self, scan_path: str,
                        progress_cb=None) -> int:
        """Walk path and record sha256+size+mtime for each file.
        Re-baselining a path replaces its previous entries."""
        scan_path = os.path.abspath(scan_path)
        count = 0
        new_bl: Dict[str, Dict] = {}
        for fp, st in self._files(scan_path):
            sha = file_sha256(fp)
            if sha is None:
                self.unread.append(fp)
                continue
            new_bl[fp] = {"sha256": sha, "size": st.st_size, "mtime": st.st_mtime}
            count += 1
            if progress_cb and count % 100 == 0:
                progress_cb(count)
        with self._lock:
            for k in [k for k in self._baseline if _path_within(k, scan_path)]:
                del self._baseline[k]
            self._baseline.update(new_bl)
            self._save()
        return count

    def verify(self, scan_path: str,
               progress_cb=None) -> Dict[str, List[str]]:
        """Compare current state to baseline.
        Returns dict: modified, added, missing, unreadable."""
        scan_path = os.path.abspath(scan_path)
        result: Dict[str, List[str]] = {
            "modified": [], "added": [], "missing": [], "unreadable": [],
        }
        with self._lock:
            bl = {k: v for k, v in self._baseline.items() if _path_within(k, scan_path)}

        current: Set[str] = set()
        for fp, _ in self._files(scan_path):
            current.add(fp)
            if progress_cb and len(current) % 100 == 0:
                progress_cb(len(current))
            if fp not in bl:
                result["added"].append(fp)
                continue
            sha = file_sha256(fp)
            if sha is None:
                result["unreadable"].append(fp)
            elif sha != bl[fp].get("sha256"):
                result["modified"].append(fp)
        self.compared = len(current)
        result["unreadable"] += self.unread
        dark = [p.rsplit(": ", 1)[0] for p in self.unread]
        # what lies in a folder that cannot be opened is not missing
        result["missing"] = [fp for fp in bl if fp not in current and not any(_path_within(fp, d) for d in dark)]
        return result

    def _files(self, top: str):
        self.unread, self.left_out = [], 0
        for fp, st in regular_files(top, self.unread, follow=True):
            if get_ext(fp) in NOISY_EXT:
                self.left_out += 1
            else:
                yield fp, st

    def covers(self, path: str) -> bool:
        """Something below this folder was remembered."""
        path = os.path.abspath(path)
        return any(_path_within(k, path) for k in self._baseline)

    def paths(self) -> List[str]:
        with self._lock:
            return sorted(self._baseline)

    def baseline_count(self) -> int:
        with self._lock:
            return len(self._baseline)

    def clear_baseline(self):
        with self._lock:
            self._baseline.clear()
            self._save()


_INTEGRITY = IntegrityMonitor()
