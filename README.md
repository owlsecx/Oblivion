<h1 align="center">🦉 Oblivion</h1>

<p align="center"><b>Ransomware Shield &amp; Security Guard</b><br/>
real-time behaviour detection · guarded process response · quarantine · integrity baseline</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-watchdog%20%7C%20psutil-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/Oblivion/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Run only on systems you own or administer. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **Oblivion is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

Oblivion is a real-time ransomware shield. It watches the filesystem, measures
Shannon entropy and write-burst patterns to spot encryption behaviour, and can
contain the offending process (guarded and reversible), quarantine affected
files, keep a SHA-256 integrity baseline, match IOC hashes / YARA rules, monitor
the network and run under systemd.

---

## 💭 Why I built this

Most ransomware "protection" is signature-based and useless against a fresh
sample. What actually gives it away is behaviour: a process rewriting hundreds
of files in seconds, each result looking like high-entropy noise. Oblivion
watches for exactly that pattern and reacts in the moment — but defensively, so
a false positive suspends rather than kills, and everything it touches can be
undone. I wanted a shield I could read end to end and trust to be reversible,
not a black box. That is Oblivion.

---

## ✨ Features

- **Real-time filesystem monitoring** with Shannon-entropy + burst analysis
- **Guarded process response** — reversible by default (suspend before kill)
- **Quarantine manager** and **SHA-256 integrity baseline**
- **Folder scan** for extensions of ransomware (on files that are not plain text), names of
  ransom notes, listed hashes, YARA rules and files that look encrypted; high entropy alone is
  only a hint, because an unknown format may just as well be compressed
- **Accepted files** with a reason: not reported while their content stays the same
- **Reports** as self-contained HTML page or JSON; says what could not be read
- **IOC hash matching** and optional **YARA** rules (graceful without `yara`)
- **Network monitor**, **threat scoring**, rate-limited syslog-capable alert log
- **systemd integration** and a daemon mode
- Interactive menu for live guard, deep scan, process manager, entropy check,
  threat log, quarantine viewer, integrity check and settings

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ with `watchdog` and `psutil`; `yara-python` only for YARA rules
- The prebuilt binary brings all of them

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `Oblivion` from the
[v2.0.0 release](https://github.com/owlsecx/Oblivion/releases/tag/v2.0.0):

```bash
chmod +x Oblivion
./Oblivion
```

**From source:**

```bash
git clone https://github.com/owlsecx/Oblivion.git
cd Oblivion
python3 -m oblivion --help
```

---

## 🚀 Usage

```bash
Oblivion                 # interactive menu
Oblivion --scan DIR --html report.html      # check a folder once (--json FILE, --yara RULES, --no-hash)
Oblivion --baseline DIR  # remember every file of a folder
Oblivion --verify DIR    # compare it with that (--html FILE, --json FILE)
Oblivion --accept FILE --reason "own container"
Oblivion --daemon        # run under systemd / headless
Oblivion --version
```

Run `python3 -m oblivion` with no arguments for the interactive menu where available. `--help` lists every option.

---

Exit code: 0 nothing found, 3 a sign of ransomware or a change was found, 1 failed, 2 wrong option.

Settings, hash list, baseline and log lie in `~/.config/oblivion` (with sudo: of root), quarantined
files in `~/.oblivion_quarantine`. A process can only be named while it has one of the files open for
writing; the guard starts in monitor-only mode and acts only after that was switched off in the settings.

---
## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
oblivion/
oblivion/__init__.py
oblivion/__main__.py
oblivion/daemon.py
oblivion/deep_scan.py
oblivion/engine.py
oblivion/entropy_check.py
oblivion/htmlkit.py
oblivion/identity.py
oblivion/integrity_baseline.py
oblivion/integrity_check.py
oblivion/interrupt.py
oblivion/ioc_manager.py
oblivion/live_guard.py
oblivion/main_menu.py
oblivion/network_monitor.py
oblivion/process_manager.py
oblivion/quarantine_viewer.py
oblivion/scan.py
oblivion/settings.py
oblivion/systemd.py
oblivion/systemd_module.py
oblivion/threat_log.py
```

---

## 🔍 Transparency

Oblivion is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/Oblivion/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
