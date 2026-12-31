from __future__ import annotations

import json
import os
import socket
from typing import Any, Callable, Dict, List

from .engine import NOISY_EXT, SUSPICIOUS_EXT, _CFG, _IOC_DB, _YARA, file_entropy_suspicious, file_sha256, get_ext, is_text, now_str, regular_files
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity import __author__, __version__, __website__

KINDS = {"ext": "Extension of ransomware", "note": "Name of a ransom note", "ioc": "Hash in the list",
         "yara": "YARA rule", "entropy": "Looks encrypted"}

def scan_folder(path: str, threshold: float, hashes: bool, yara: bool,
                found: Callable[[str, str, str], None], step: Callable[[int], None]) -> Dict[str, Any]:
    """Check every ordinary file. High entropy alone is only a hint: a format that
    is not known here can be compressed just as well."""
    cfg = _CFG
    maxb = cfg.max_hash_mb * 1_048_576
    unread: List[str] = []
    res: Dict[str, Any] = {"folder": path, "time": now_str(), "host": socket.gethostname(), "entropy_threshold": threshold,
                           "files": 0, "entropy_checked": 0, "excluded": 0, "too_large": 0, "accepted": [],
                           "hashes": hashes, "yara": yara, "findings": [], "unread": unread, "rules_failed": []}
    _YARA.failed.clear()
    for fp, st in regular_files(path, unread):
        if cfg.is_excluded(fp):
            res["excluded"] += 1
            continue
        res["files"] += 1
        step(res["files"])
        ext, hits = get_ext(fp), []
        if ext in SUSPICIOUS_EXT and not is_text(fp):
            hits.append(("ext", ext))
        note = _IOC_DB.check_path(fp) if cfg.ransom_note_detect else None
        if note:
            hits.append(("note", note))
        readable = True
        if st.st_size > 4_096 and ext not in NOISY_EXT:
            high, ent = file_entropy_suspicious(fp, threshold, cfg.sample_bytes)
            readable = ent >= 0
            res["entropy_checked"] += readable
            if high:
                hits.append(("entropy", f"{ent:.3f}"))
        elif st.st_size:
            readable = os.access(fp, os.R_OK)
        if not readable:
            unread.append(f"{fp}: not readable")
        elif (hashes or yara) and st.st_size > maxb:
            res["too_large"] += 1
        else:
            label = _IOC_DB.check_hash(file_sha256(fp) or "") if hashes else None
            if label:
                hits.append(("ioc", label))
            rules = _YARA.match(fp, maxb) if yara else []
            if rules:
                hits.append(("yara", ", ".join(rules)))
        if hits and cfg.is_accepted(fp):
            res["accepted"].append({"file": fp, "reason": cfg.accepted[os.path.abspath(fp)].get("reason", "")})
            continue
        if hits:
            res["findings"].append({"file": fp, "size": st.st_size, "hits": [{"kind": k, "detail": d} for k, d in hits]})
        for kind, detail in hits:
            found(kind, fp, detail)
    res["rules_failed"] = [f"{f}: {why}" for f, why in _YARA.failed.items()]
    res["indicators"] = sum(any(h["kind"] != "entropy" for h in f["hits"]) for f in res["findings"])
    res["entropy_only"] = len(res["findings"]) - res["indicators"]
    return res

def count(res: Dict[str, Any], kind: str) -> int:
    return sum(h["kind"] == kind for f in res["findings"] for h in f["hits"])

def scan_verdict(res: Dict[str, Any]) -> str:
    if res["indicators"]:
        return f"{res['indicators']} file(s) with a sign of ransomware or a match — review them."
    if not res["files"]:
        return "No file was checked: nothing can be said."
    text = "No sign of ransomware found."
    if res["entropy_only"]:
        text += f" {res['entropy_only']} file(s) look encrypted or are compressed in a format not known here."
    if res["unread"]:
        text += f" {len(res['unread'])} place(s) could not be read and are not covered."
    return text

def _notes(title: str, lines: List[str]) -> str:
    more = f"<p>and {len(lines) - 500} more, see the JSON report</p>" if len(lines) > 500 else ""
    return f"<h2>{title}</h2>" + html_table([title], [[x] for x in lines[:500]]) + more if lines else ""

def scan_page(res: Dict[str, Any]) -> str:
    body = html_tiles([("Files", res["files"], res["folder"])] + [(name, count(res, kind), "") for kind, name in KINDS.items()]
                      + [("Not read", len(res["unread"]), ""), ("Accepted", len(res["accepted"]), "")])
    body += f"<p>{scan_verdict(res)}</p>"
    rows = []
    for f in sorted(res["findings"], key=lambda f: all(h["kind"] == "entropy" for h in f["hits"])):
        chips = " ".join(html_chip(KINDS[h["kind"]], "medium" if h["kind"] == "entropy" else "critical") for h in f["hits"])
        rows.append([(chips, ""), f["file"], f["size"], "; ".join(h["detail"] for h in f["hits"])])
    body += "<h2>Findings</h2>" + (html_search("Filter by file or finding…") + html_table(["Finding", "File", "Bytes", "Detail"], rows, True) if rows else "<p>none</p>")
    body += _notes("Accepted", [f"{a['file']}: {a['reason']}" for a in res["accepted"]]) + _notes("Not read", res["unread"]) + _notes("Rules failed", res["rules_failed"])
    return html_page("Oblivion", __version__, f"{__author__} · {__website__}", "Folder scan",
                     [("Host", res["host"]), ("Folder", res["folder"]), ("Time", res["time"]), ("Entropy threshold", res["entropy_threshold"]),
                      ("Excluded by settings", res["excluded"]), ("Above the size limit for hashes and rules", res["too_large"])], body)

def verify_page(res: Dict[str, Any]) -> str:
    diff = res["changes"]
    body = html_tiles([(k.capitalize(), len(v), "") for k, v in diff.items()] + [("Compared", res["compared"], "")])
    rows = [[(html_chip(k, {"modified": "critical", "added": "high", "missing": "high"}.get(k, "medium")), ""), f] for k, v in diff.items() for f in v]
    body += "<h2>Changes</h2>" + (html_search("Filter by file…") + html_table(["Change", "File"], rows, True) if rows else "<p>none</p>")
    return html_page("Oblivion", __version__, f"{__author__} · {__website__}", "Integrity check",
                     [("Host", socket.gethostname()), ("Folder", res["folder"]), ("Time", res["time"]), ("Left out by extension", res["left_out"])], body)

def as_json(res: Dict[str, Any]) -> str:
    return json.dumps({"tool": "Oblivion", "version": __version__, **res}, indent=2, ensure_ascii=False)
