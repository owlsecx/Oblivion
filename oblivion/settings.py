from __future__ import annotations

from .integrity_baseline import _INTEGRITY
from .engine import _IOC_DB
from .engine import _set_engine
import os
from typing import List

from .engine import _ALERT_LOG
from .engine import C, CONFIG_FILE, HAVE_YARA, _confirm_typed, _path_within, _prompt, _prompt_bool, _prompt_choice, _prompt_float, _prompt_int, banner, clear, err, human_size, nfo, ok, print_header, row, section, warn
from .engine import _CFG
from .engine import GuardEngine
from .engine import _YARA
from .engine import _get_engine
from .engine import QUARANTINE_FORBIDDEN_ROOTS

def settings():
    clear(); banner()
    print_header("Settings", f"Config: {CONFIG_FILE}")
    print()

    cfg = _CFG

    section("Watch & Detection")
    for i, p in enumerate(cfg.watch_paths, 1):
        row(f"Watch path [{i}]", p)
    row("Behavior window",   f"{cfg.behavior_window}s")
    row("Burst threshold",   cfg.burst_threshold)
    row("Unique threshold",  cfg.unique_threshold)
    row("Entropy threshold", cfg.entropy_threshold)
    row("High-ent trigger",  cfg.high_ent_trigger)
    row("Sample bytes",      human_size(cfg.sample_bytes))
    row("Max entropy check", cfg.max_entropy_check)
    row("Alert cooldown",    f"{cfg.alert_cooldown}s")
    row("Ransom note detect",cfg.ransom_note_detect)
    row("IOC check",         cfg.ioc_check_enabled)

    section("Response")
    row("Dry-run (monitor)", cfg.dry_run,
        val_color=C.GREEN if cfg.dry_run else C.RED)
    row("Auto-respond procs",cfg.auto_kill)
    row("Response action",   cfg.kill_action)
    row("Auto-quarantine",   cfg.auto_quarantine)
    row("YARA rules",        cfg.yara_rules_path or "(none)")
    row("Max hash size",     f"{cfg.max_hash_mb} MB")
    row("Quarantine dir",    cfg.quarantine_dir)
    row("Output dir",        cfg.output_dir)
    row("Log limit",         cfg.log_limit)
    row("Syslog enabled",    cfg.syslog_enabled)

    section("Exclusions & Whitelist")
    row("Exclude patterns",  len(cfg.exclude_patterns))
    row("Whitelist procs",   len(cfg.whitelist_procs))
    row("Whitelist paths",   len(cfg.whitelist_paths))
    row("Accepted files",    len(cfg.accepted))

    print()
    if not _prompt_bool("Edit settings?"):
        return

    engine = _get_engine()
    if engine.running:
        warn("Stop the guard before changing settings."); return

    section("Watch Paths")
    nfo("Current paths: " + ", ".join(cfg.watch_paths))
    wp_raw = _prompt("Watch paths (comma-separated)",
                     ",".join(cfg.watch_paths))
    new_wp = []
    for p in (x.strip() for x in wp_raw.split(",")):
        if not p:
            continue
        p = os.path.abspath(os.path.expanduser(p))
        if os.path.isdir(p):
            new_wp.append(p)
        else:
            warn(f"Ignoring non-directory: {p}")
    if new_wp:
        cfg.watch_paths = new_wp
    else:
        warn("No valid watch paths entered — keeping previous list.")

    section("Detection Thresholds")
    cfg.behavior_window   = _prompt_int("Behavior window (s)",  cfg.behavior_window,   5, 300)
    cfg.burst_threshold   = _prompt_int("Burst threshold",      cfg.burst_threshold,  10, 9999)
    cfg.unique_threshold  = _prompt_int("Unique threshold",     cfg.unique_threshold,  5, 9999)
    cfg.entropy_threshold = _prompt_float("Entropy threshold",  cfg.entropy_threshold, 1.0, 8.0)
    cfg.high_ent_trigger  = _prompt_int("High-ent trigger",     cfg.high_ent_trigger,  1, 9999)
    cfg.sample_bytes      = _prompt_int("Sample bytes",         cfg.sample_bytes,   1024, 1_048_576)
    cfg.max_entropy_check = _prompt_int("Max entropy check",    cfg.max_entropy_check, 10, 10_000)
    cfg.alert_cooldown    = _prompt_int("Alert cooldown (s)",   cfg.alert_cooldown,    10, 3600)
    cfg.max_hash_mb       = _prompt_int("Max file size to hash/YARA (MB)", cfg.max_hash_mb, 1, 4096)
    cfg.ransom_note_detect= _prompt_bool("Ransom note detect",  cfg.ransom_note_detect)
    cfg.ioc_check_enabled = _prompt_bool("IOC hash check",      cfg.ioc_check_enabled)

    section("Response")
    nfo("Dry-run = detect & log only; nothing is suspended, killed or moved.")
    want_dry = _prompt_bool("Dry-run / monitor-only mode?", cfg.dry_run)
    if cfg.dry_run and not want_dry:
        warn("Disabling dry-run lets Oblivion act on processes/files automatically.")
        if not _confirm_typed("Enable ACTIVE RESPONSE"):
            want_dry = True
    cfg.dry_run         = want_dry
    cfg.auto_kill       = _prompt_bool("Auto-respond to culprit processes?", cfg.auto_kill)
    ka = _prompt_choice("Response action", ["S=suspend", "T=terminate"],
                        "S" if cfg.kill_action == "suspend" else "T")
    cfg.kill_action     = "terminate" if ka == "T" else "suspend"
    cfg.auto_quarantine = _prompt_bool("Auto-quarantine flagged files?", cfg.auto_quarantine)
    qd = os.path.abspath(os.path.expanduser(_prompt("Quarantine dir", cfg.quarantine_dir)))
    if any(_path_within(qd, r) for r in QUARANTINE_FORBIDDEN_ROOTS) or qd == "/":
        warn(f"Refusing system location for quarantine: {qd}")
    else:
        cfg.quarantine_dir = qd
    cfg.output_dir      = os.path.abspath(os.path.expanduser(
                              _prompt("Output dir", cfg.output_dir)))
    cfg.log_limit       = _prompt_int("Log limit",  cfg.log_limit, 100, 100_000)
    _ALERT_LOG.set_limit(cfg.log_limit)

    section("Syslog")
    prev_syslog = cfg.syslog_enabled
    cfg.syslog_enabled = _prompt_bool("Enable syslog?", cfg.syslog_enabled)
    if cfg.syslog_enabled and not prev_syslog:
        _ALERT_LOG.enable_syslog()
    elif not cfg.syslog_enabled and prev_syslog:
        _ALERT_LOG.disable_syslog()

    def _list_prompt(label: str, cur: List[str]) -> List[str]:
        nfo(f"Current {label}: " + (", ".join(cur) or "(none)") +
            "   ('-' clears)")
        raw = _prompt(f"{label} (comma-separated)", ",".join(cur))
        if raw.strip() == "-":
            return []
        return [p.strip() for p in raw.split(",") if p.strip()]

    section("Exclusions & Whitelist")
    cfg.exclude_patterns = _list_prompt("Exclude patterns (fnmatch)", cfg.exclude_patterns)
    cfg.whitelist_procs  = _list_prompt("Whitelist process names",    cfg.whitelist_procs)
    cfg.whitelist_paths  = [os.path.abspath(os.path.expanduser(p)) for p in
                            _list_prompt("Whitelist paths", cfg.whitelist_paths)]

    # Rebuild the engine with new settings; the quarantine follows its folder
    _set_engine(GuardEngine(cfg, _ALERT_LOG))

    try:
        cfg.save()
        print()
        ok(f"Settings saved to {CONFIG_FILE}")
    except OSError as exc:
        err(f"Could not save settings: {exc}")

    for iss in cfg.validate():
        warn(iss)


def _startup():
    """Load persisted config and apply it to the global services."""
    _CFG.load()
    for problem in _CFG.problems + [x for x in (_IOC_DB.error, _INTEGRITY.error) if x]:
        warn(problem)
        _ALERT_LOG.add("warn", problem)
    _ALERT_LOG.set_limit(_CFG.log_limit)
    if _CFG.syslog_enabled:
        _ALERT_LOG.enable_syslog()
    if _CFG.yara_rules_path and HAVE_YARA:
        if not _YARA.load(_CFG.yara_rules_path):
            _ALERT_LOG.add("warn", f"YARA rules not loaded: {_YARA.error}")
            warn(f"YARA rules not loaded: {_YARA.error}")
    elif _CFG.yara_rules_path:
        warn("YARA rules are set, but yara-python is not installed")
