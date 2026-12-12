"""Module 02: Linux Configuration & Persistence Forensics — Service & Parsers."""

from __future__ import annotations

import hashlib
import re
import stat
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.security.forensic_security import calculate_file_hashes


SUSPICIOUS_CMD_PATTERNS = (
    (re.compile(r"(/tmp/|/var/tmp/|/dev/shm/)", re.I), "Executes from world-writable temporary directory"),
    (re.compile(r"(curl|wget)\s+https?://", re.I), "Downloads remote payload via HTTP/HTTPS"),
    (re.compile(r"\b(nc|ncat|netcat|socat)\b", re.I), "References network utility often used for reverse shells"),
    (re.compile(r"base64\s+-d", re.I), "Decodes base64 payload inline"),
    (re.compile(r"LD_PRELOAD=", re.I), "Sets LD_PRELOAD dynamic linker hijack"),
)


def _file_meta(path: Path) -> dict[str, Any]:
    try:
        st = path.stat()
        mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
        sha = calculate_file_hashes(path, ("sha256",))["sha256"] if st.st_size <= 5 * 1024 * 1024 else ""
        return {"mtime_utc": mtime, "size": st.st_size, "sha256": sha}
    except OSError:
        return {"mtime_utc": "", "size": 0, "sha256": ""}


def _check_suspicious(text: str) -> list[str]:
    reasons = []
    for rx, desc in SUSPICIOUS_CMD_PATTERNS:
        if rx.search(text):
            reasons.append(desc)
    return reasons


def analyze_linux_configuration(
    root_dir: Path,
    *,
    protected_cron_reader: Callable[[], tuple[dict[str, tuple[bytes, int]] | None, list[str]]] | None = None,
) -> dict[str, Any]:
    """Discover and parse native Linux configuration and persistence artifacts under root_dir."""
    entries: list[dict[str, Any]] = []
    users: list[dict[str, Any]] = []
    system_info: dict[str, str] = {}
    warnings: list[str] = []
    permission_warnings: dict[Path, str] = {}

    def note_unreadable(path: Path, error: OSError) -> None:
        reason = "permission denied" if isinstance(error, PermissionError) else (error.strerror or str(error))
        warning = f"Skipped {path}: {reason}"
        if isinstance(error, PermissionError):
            permission_warnings[path] = warning
        if warning not in warnings:
            warnings.append(warning)

    def is_file(path: Path) -> bool:
        try:
            return stat.S_ISREG(path.stat().st_mode)
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError as error:
            note_unreadable(path, error)
            return False

    def list_directory(path: Path) -> list[Path]:
        try:
            return list(path.iterdir())
        except (FileNotFoundError, NotADirectoryError):
            return []
        except OSError as error:
            note_unreadable(path, error)
            return []

    def read_text(path: Path) -> str | None:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as source:
                return source.read(1024 * 1024)
        except OSError as error:
            note_unreadable(path, error)
            return None

    def add_entry(
        category: str,
        name: str,
        source_path: Path,
        summary: str,
        risk: str = "Info",
        explanation: str = "",
        raw_excerpt: str = "",
        source_meta: dict[str, Any] | None = None,
    ) -> None:
        meta = _file_meta(source_path) if source_meta is None else source_meta
        entries.append({
            "category": category,
            "name": name,
            "source_path": str(source_path),
            "summary": summary,
            "risk": risk,
            "explanation": explanation,
            "mtime_utc": meta["mtime_utc"],
            "sha256": meta["sha256"],
            "raw_excerpt": raw_excerpt[:500],
        })

    # 1. System Identification
    os_rel = root_dir / "etc" / "os-release"
    if is_file(os_rel):
        txt = read_text(os_rel) or ""
        for line in txt.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                system_info[k.strip()] = v.strip().strip('"')
        add_entry("Other Configuration", "os-release", os_rel, system_info.get("PRETTY_NAME", "OS Release"), raw_excerpt=txt)

    hostname_f = root_dir / "etc" / "hostname"
    if is_file(hostname_f):
        hn = (read_text(hostname_f) or "").strip()
        system_info["hostname"] = hn
        add_entry("Other Configuration", "hostname", hostname_f, f"Hostname: {hn}", raw_excerpt=hn)

    hosts_f = root_dir / "etc" / "hosts"
    if is_file(hosts_f):
        txt = read_text(hosts_f) or ""
        add_entry("Other Configuration", "hosts", hosts_f, f"{len(txt.splitlines())} lines in /etc/hosts", raw_excerpt=txt)

    fstab_f = root_dir / "etc" / "fstab"
    if is_file(fstab_f):
        txt = read_text(fstab_f) or ""
        add_entry("Other Configuration", "fstab", fstab_f, f"Mount table ({len(txt.splitlines())} lines)", raw_excerpt=txt)

    # 2. User Accounts (/etc/passwd)
    passwd_f = root_dir / "etc" / "passwd"
    if is_file(passwd_f):
        for line in (read_text(passwd_f) or "").splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) >= 7:
                uname, _, uid_s, gid_s, gecos, home, shell = parts[:7]
                uid = int(uid_s) if uid_s.isdigit() else -1
                gid = int(gid_s) if gid_s.isdigit() else -1
                users.append({
                    "username": uname,
                    "uid": uid,
                    "gid": gid,
                    "gecos": gecos,
                    "home": home,
                    "shell": shell,
                })
                if uid == 0 and uname != "root":
                    add_entry(
                        "User Persistence",
                        f"UID 0 Account: {uname}",
                        passwd_f,
                        f"Non-root account '{uname}' has UID 0 (root equivalent).",
                        risk="High",
                        explanation="Multiple UID 0 accounts can indicate backdoor administrative access.",
                        raw_excerpt=line,
                    )

    # 3. Sudoers
    sudo_files = [root_dir / "etc" / "sudoers"]
    sudo_d = root_dir / "etc" / "sudoers.d"
    sudo_files.extend(p for p in list_directory(sudo_d) if is_file(p))
    for sf in sudo_files:
        if is_file(sf):
            txt = read_text(sf)
            if txt is None:
                continue
            for line in txt.splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if "NOPASSWD" in s:
                    add_entry(
                        "User Persistence",
                        f"Sudo NOPASSWD ({sf.name})",
                        sf,
                        s,
                        risk="Medium",
                        explanation="Passwordless sudo rule grants privilege escalation without authentication.",
                        raw_excerpt=s,
                    )

    # 4. SSH Configuration & Authorized Keys
    sshd_cfg = root_dir / "etc" / "ssh" / "sshd_config"
    if is_file(sshd_cfg):
        txt = read_text(sshd_cfg) or ""
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if re.match(r"^PermitRootLogin\s+yes", s, re.I):
                add_entry(
                    "SSH Persistence",
                    "sshd_config: PermitRootLogin yes",
                    sshd_cfg,
                    s,
                    risk="Medium",
                    explanation="Direct root SSH login is enabled in sshd_config.",
                    raw_excerpt=s,
                )

    home_roots = [root_dir / "root"]
    home_dir = root_dir / "home"
    home_roots.extend(list_directory(home_dir))

    for hroot in home_roots:
        ak = hroot / ".ssh" / "authorized_keys"
        if is_file(ak):
            txt = read_text(ak) or ""
            keys = [l for l in txt.splitlines() if l.strip() and not l.strip().startswith("#")]
            add_entry(
                "SSH Persistence",
                f"authorized_keys ({hroot.name})",
                ak,
                f"{len(keys)} authorized SSH key(s) for {hroot.name}",
                risk="Low" if keys else "Info",
                explanation="Authorized SSH keys allow passwordless remote login as this user.",
                raw_excerpt=txt,
            )

        # Shell startup persistence
        for sh_name in (".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile"):
            sh_file = hroot / sh_name
            if is_file(sh_file):
                txt = read_text(sh_file)
                if txt is None:
                    continue
                reasons = _check_suspicious(txt)
                add_entry(
                    "Shell Persistence",
                    f"{hroot.name}/{sh_name}",
                    sh_file,
                    f"Shell startup file ({len(txt.splitlines())} lines)",
                    risk="High" if reasons else "Info",
                    explanation="; ".join(reasons) if reasons else "Standard shell startup script.",
                    raw_excerpt=txt,
                )

        # XDG Autostart
        xdg = hroot / ".config" / "autostart"
        for df in list_directory(xdg):
            if df.suffix != ".desktop" or not is_file(df):
                continue
            txt = read_text(df)
            if txt is None:
                continue
            reasons = _check_suspicious(txt)
            add_entry(
                "Desktop Autostart",
                df.name,
                df,
                f"User XDG autostart entry ({hroot.name})",
                risk="High" if reasons else "Low",
                explanation="; ".join(reasons) if reasons else "Runs automatically on desktop session login.",
                raw_excerpt=txt,
            )

    # 5. Systemd Services & Timers
    systemd_dirs = [
        root_dir / "etc" / "systemd" / "system",
        root_dir / "lib" / "systemd" / "system",
    ]
    for sdir in systemd_dirs:
        for unit in list_directory(sdir):
            if unit.suffix not in {".service", ".timer"}:
                continue
            if is_file(unit):
                txt = read_text(unit)
                if txt is None:
                    continue
                reasons = _check_suspicious(txt)
                exec_lines = [l.strip() for l in txt.splitlines() if l.strip().startswith("ExecStart=")]
                summary = exec_lines[0] if exec_lines else f"Systemd unit: {unit.name}"
                add_entry(
                    "Systemd Persistence",
                    unit.name,
                    unit,
                    summary,
                    risk="High" if reasons else "Info",
                    explanation="; ".join(reasons) if reasons else "Systemd service/timer unit.",
                    raw_excerpt=txt,
                )

    # 6. Cron & rc.local
    cron_targets = [root_dir / "etc" / "crontab"]
    cron_d = root_dir / "etc" / "cron.d"
    cron_targets.extend(p for p in list_directory(cron_d) if is_file(p))
    spool_cron = root_dir / "var" / "spool" / "cron" / "crontabs"
    cron_targets.extend(p for p in list_directory(spool_cron) if is_file(p))

    def add_cron(path: Path, txt: str, meta: dict[str, Any] | None = None) -> None:
        active_lines = [line for line in txt.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        reasons = _check_suspicious(txt)
        add_entry(
            "Cron Persistence", path.name, path,
            f"{len(active_lines)} active cron job line(s)",
            risk="High" if reasons else ("Low" if active_lines else "Info"),
            explanation="; ".join(reasons) if reasons else "Scheduled cron execution.",
            raw_excerpt=txt, source_meta=meta,
        )

    readable_cron: set[Path] = set()
    for cf in cron_targets:
        if is_file(cf):
            txt = read_text(cf)
            if txt is None:
                continue
            add_cron(cf, txt)
            readable_cron.add(cf)

    denied_cron = {path for path in permission_warnings if path == spool_cron or path.parent == spool_cron}
    protected_crontabs_read = 0
    if denied_cron and protected_cron_reader is not None:
        protected, scan_notes = protected_cron_reader()
        warnings.extend(scan_notes)
        if protected is not None:
            recovered_warnings = {
                permission_warnings[path]
                for path in denied_cron if path == spool_cron or path.name in protected
            }
            warnings[:] = [warning for warning in warnings if warning not in recovered_warnings]
            for name, (payload, mtime) in protected.items():
                path = spool_cron / name
                if path not in readable_cron:
                    try:
                        mtime_utc = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()
                    except (ValueError, OverflowError, OSError):
                        mtime_utc = ""
                    add_cron(path, payload.decode("utf-8", errors="replace"), {
                        "mtime_utc": mtime_utc,
                        "size": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    })
                    protected_crontabs_read += 1

    rc_local = root_dir / "etc" / "rc.local"
    if is_file(rc_local):
        txt = read_text(rc_local) or ""
        reasons = _check_suspicious(txt)
        add_entry(
            "Systemd Persistence",
            "rc.local",
            rc_local,
            "Legacy boot-time script /etc/rc.local",
            risk="High" if reasons else "Low",
            explanation="; ".join(reasons) if reasons else "Executed at system boot if enabled.",
            raw_excerpt=txt,
        )

    # 7. Dynamic Library Persistence (/etc/ld.so.preload)
    ld_preload = root_dir / "etc" / "ld.so.preload"
    if is_file(ld_preload):
        txt = (read_text(ld_preload) or "").strip()
        if txt:
            add_entry(
                "Dynamic Library Persistence",
                "ld.so.preload",
                ld_preload,
                f"Preloaded shared libraries: {txt}",
                risk="High",
                explanation="/etc/ld.so.preload injects shared libraries into every dynamically linked process (common rootkit vector).",
                raw_excerpt=txt,
            )

    # 8. Kernel Modules & Udev Rules
    mod_d = root_dir / "etc" / "modules-load.d"
    for mf in list_directory(mod_d):
        if mf.suffix != ".conf" or not is_file(mf):
            continue
        txt = read_text(mf)
        if txt is None:
            continue
        add_entry("Kernel Persistence", mf.name, mf, "Kernel module auto-load config", raw_excerpt=txt)

    udev_d = root_dir / "etc" / "udev" / "rules.d"
    for uf in list_directory(udev_d):
        if uf.suffix != ".rules" or not is_file(uf):
            continue
        txt = read_text(uf)
        if txt is None:
            continue
        reasons = _check_suspicious(txt)
        add_entry(
            "Kernel Persistence",
            uf.name,
            uf,
            "Custom udev rule",
            risk="High" if reasons else "Info",
            explanation="; ".join(reasons) if reasons else "Triggered on hardware/device events.",
            raw_excerpt=txt,
        )

    return {
        "root_dir": str(root_dir),
        "system_info": system_info,
        "users": users,
        "entries": entries,
        "protected_crontabs_read": protected_crontabs_read,
        "warnings": warnings,
    }
