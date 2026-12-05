from __future__ import annotations

from . import engine

from . import engine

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
        self._load()

    def _load(self):
        if BASELINE_FILE.exists():
            try:
                with open(BASELINE_FILE, encoding="utf-8") as f:
                    self._baseline = json.load(f)
            except Exception:
                self._baseline = {}

    def _save(self):
        _atomic_write_json(BASELINE_FILE, self._baseline)

    def create_baseline(self, scan_path: str,
                        progress_cb=None) -> int:
        """Walk path and record sha256+size+mtime for each file.
        Re-baselining a path replaces its previous entries."""
        scan_path = os.path.abspath(scan_path)
        count = 0
        new_bl: Dict[str, Dict] = {}
        for root, _, files in os.walk(scan_path):
            for fname in files:
                fp = os.path.join(root, fname)
                if get_ext(fp) in NOISY_EXT:
                    continue
                sha = file_sha256(fp)
                if sha is None:
                    continue
                try:
                    st = os.stat(fp)
                    new_bl[fp] = {
                        "sha256": sha,
                        "size":   st.st_size,
                        "mtime":  st.st_mtime,
                    }
                    count += 1
                    if progress_cb and count % 100 == 0:
                        progress_cb(count)
                except Exception:
                    pass
        with self._lock:
            for k in [k for k in self._baseline if _path_within(k, scan_path)]:
                del self._baseline[k]
            self._baseline.update(new_bl)
            self._save()
        return count

    def verify(self, scan_path: str,
               progress_cb=None) -> Dict[str, List[str]]:
        """Compare current state to baseline.
        Returns dict: modified, added, missing."""
        scan_path = os.path.abspath(scan_path)
        result: Dict[str, List[str]] = {
            "modified": [], "added": [], "missing": [],
        }
        with self._lock:
            bl = dict(self._baseline)

        current: Set[str] = set()
        count = 0
        for root, _, files in os.walk(scan_path):
            for fname in files:
                fp = os.path.join(root, fname)
                if get_ext(fp) in NOISY_EXT:
                    continue
                current.add(fp)
                count += 1
                if progress_cb and count % 100 == 0:
                    progress_cb(count)

                if fp not in bl:
                    result["added"].append(fp)
                else:
                    sha = file_sha256(fp)
                    if sha and sha != bl[fp].get("sha256"):
                        result["modified"].append(fp)

        for fp in bl:
            if _path_within(fp, scan_path) and fp not in current:
                result["missing"].append(fp)

        return result

    def baseline_count(self) -> int:
        with self._lock:
            return len(self._baseline)

    def clear_baseline(self):
        with self._lock:
            self._baseline.clear()
            self._save()


_INTEGRITY = IntegrityMonitor()
