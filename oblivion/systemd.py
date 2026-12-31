from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

from .identity import __version__
from .engine import is_root
from .engine import _CFG

SERVICE_PATH = Path("/etc/systemd/system/oblivion.service")


SERVICE_TEMPLATE = """\
[Unit]
Description=Oblivion Ransomware Shield v{version}
Documentation=https://owlsec.org
After=local-fs.target

[Service]
Type=simple
Environment=HOME={home}
{extra}ExecStart={execstart} --daemon
Restart=on-failure
RestartSec=10
KillSignal=SIGTERM
TimeoutStopSec=20
StandardOutput=journal
StandardError=journal
SyslogIdentifier=oblivion

[Install]
WantedBy=multi-user.target
"""


def _self_command() -> str:
    """Command that re-launches this program (works for the PyInstaller
    one-file binary too, where __file__ points into a temp dir)."""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    if __package__:
        return f'"{sys.executable}" -m {__package__}'
    return f'"{sys.executable}" "{os.path.abspath(__file__)}"'

def _package_path() -> str:
    """Where the package lies, if it was started from its folder and not installed."""
    if getattr(sys, "frozen", False) or not __package__:
        return ""
    return f'Environment="PYTHONPATH={os.path.dirname(os.path.dirname(os.path.abspath(__file__)))}"\n'


def generate_service_file() -> str:
    return SERVICE_TEMPLATE.format(
        version=__version__,
        execstart=_self_command().replace("%", "%%"),
        extra=_package_path().replace("%", "%%"),
        home=str(Path.home()),
    )


def _run(cmd: List[str]) -> Tuple[int, str]:
    try:
        # a packaged program carries its own libraries, which systemctl must not load
        env = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}
        if "LD_LIBRARY_PATH_ORIG" in env:
            env["LD_LIBRARY_PATH"] = env.pop("LD_LIBRARY_PATH_ORIG")
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env)
        return r.returncode, (r.stdout + r.stderr).strip()
    except FileNotFoundError:
        return 127, f"{cmd[0]} not found"
    except Exception as exc:
        return 1, str(exc)


def install_systemd_service(enable: bool = False) -> Tuple[bool, str]:
    if not is_root():
        return False, "root required (the daemon must run as root to contain processes)"
    if not shutil.which("systemctl"):
        return False, "systemctl not found — systemd not available"
    try:
        _CFG.save()     # daemon reads the same config file
        SERVICE_PATH.write_text(generate_service_file(), encoding="utf-8")
        os.chmod(SERVICE_PATH, 0o644)
    except Exception as exc:
        return False, str(exc)
    rc, out = _run(["systemctl", "daemon-reload"])
    if rc != 0:
        return False, f"daemon-reload failed: {out}"
    if enable:
        rc, out = _run(["systemctl", "enable", "--now", "oblivion.service"])
        if rc != 0:
            return False, f"enable failed: {out}"
    return True, str(SERVICE_PATH)


def remove_systemd_service() -> Tuple[bool, str]:
    if not SERVICE_PATH.exists():
        return False, "Service file not found."
    if not is_root():
        return False, "root required"
    _run(["systemctl", "disable", "--now", "oblivion.service"])
    try:
        SERVICE_PATH.unlink()
    except Exception as exc:
        return False, str(exc)
    _run(["systemctl", "daemon-reload"])
    return True, str(SERVICE_PATH)
