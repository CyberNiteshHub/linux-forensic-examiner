"""Module 11: Linux Log Forensics — Service & Parsers (including .gz rotated logs)."""

from __future__ import annotations

import gzip
import json
import re
import shutil
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from typing import Any

from app.security.forensic_security import run_safe_subprocess

SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\[:]+)(?:\[\d+\])?:\s*(.*)$")
ISO_LOG_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\s]*)\s+(\S+)\s+([^\[:]+)(?:\[\d+\])?:\s*(.*)$")
IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
USER_RE = re.compile(r"(?:for (?:invalid user )?|USER=|user=|sudo:\s+)([A-Za-z0-9._-]+)")


def _extract_forensic_fields(proc: str, msg: str, cat: str) -> tuple[str, str, str]:
    """Extract user, source IP, and human-readable forensic note from a log message."""
    ip_m = IPV4_RE.search(msg)
    src_ip = ip_m.group(1) if ip_m else ""
    u_m = USER_RE.search(msg)
    user = u_m.group(1) if u_m else ""

    notes = {
        "Failed Authentication": "Authentication failure / possible brute-force attempt",
        "Authentication Success": "Successful login / session opened",
        "Sudo Execution": "Privilege escalation command recorded via sudo",
        "Firewall": "Firewall packet action (UFW / iptables / nftables)",
        "Service Failure": "Systemd unit / service failure event",
        "Kernel Error": "Kernel error / segfault / OOM condition",
        "Kernel USB": "USB hardware attach/detach kernel event",
        "Systemd Service": "Systemd service lifecycle event",
    }
    return user, src_ip, notes.get(cat, "System / daemon log record")


def _parse_syslog_ts(raw_ts: str, year: int, source_timezone: tzinfo) -> str:
    try:
        dt = datetime.strptime(f"{year:04d} {raw_ts}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=source_timezone).astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return ""


def _categorize_log_line(proc: str, msg: str) -> tuple[str, str]:
    p = proc.lower()
    m = msg.lower()
    if "sshd" in p or "pam_unix" in m:
        if "failed" in m or "invalid user" in m or "authentication failure" in m:
            return "Failed Authentication", "Medium"
        if "accepted" in m or "session opened" in m:
            return "Authentication Success", "Info"
        return "SSH / Auth", "Info"
    if "sudo" in p:
        return "Sudo Execution", "Low"
    if "ufw" in m or "iptables" in m or "nft" in m:
        return "Firewall", "Low"
    if "kernel" in p:
        if "usb" in m:
            return "Kernel USB", "Info"
        if "segfault" in m or "oom" in m or "error" in m:
            return "Kernel Error", "Medium"
        return "Kernel", "Info"
    if "systemd" in p:
        if "failed" in m:
            return "Service Failure", "Medium"
        return "Systemd Service", "Info"
    return "General System Log", "Info"


def _read_log_lines(path: Path, max_lines: int = 5000) -> list[str]:
    try:
        if path.suffix == ".gz":
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                return [fh.readline() for _ in range(max_lines)]
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return [fh.readline() for _ in range(max_lines)]
    except OSError:
        return []


def analyze_linux_logs(
    target: Path, year_hint: int | None = None, *, source_timezone: tzinfo | None = None
) -> dict[str, Any]:
    """Discover and parse Linux log files (plain or .gz) under target file or directory."""
    files: list[Path] = []
    if target.is_file():
        files.append(target)
    elif target.is_dir():
        var_log = target / "var" / "log"
        search_dir = var_log if var_log.is_dir() else target
        for p in sorted(search_dir.rglob("*")):
            if p.is_file() and (
                p.name.endswith((".log", ".gz"))
                or p.name in ("syslog", "messages", "secure", "dmesg", "auth.log", "kern.log", "audit.log")
            ):
                files.append(p)

    events: list[dict[str, Any]] = []
    scanned_files = files[:30]
    for lf in scanned_files:
        for line in _read_log_lines(lf):
            s = line.rstrip("\r\n")
            if not s:
                continue
            ts_utc = ""
            raw_ts = ""
            host = ""
            proc = lf.name
            msg = s
            if m := ISO_LOG_RE.match(s):
                raw_ts, host, proc, msg = m.group(1), m.group(2), m.group(3), m.group(4)
                try:
                    parsed = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                    if parsed.tzinfo is None and source_timezone is not None:
                        parsed = parsed.replace(tzinfo=source_timezone)
                    if parsed.tzinfo is not None:
                        ts_utc = parsed.astimezone(timezone.utc).isoformat()
                except (ValueError, OverflowError):
                    pass
            elif m := SYSLOG_RE.match(s):
                raw_ts, host, proc, msg = m.group(1), m.group(2), m.group(3), m.group(4)
                if year_hint is not None and source_timezone is not None:
                    ts_utc = _parse_syslog_ts(raw_ts, year_hint, source_timezone)

            cat, sev = _categorize_log_line(proc, msg)
            user, src_ip, f_note = _extract_forensic_fields(proc, msg, cat)
            events.append({
                "timestamp_utc": ts_utc,
                "raw_ts": raw_ts,
                "host": host,
                "process": proc.strip(),
                "category": cat,
                "severity": sev,
                "user": user,
                "source_ip": src_ip,
                "forensic_note": f_note,
                "message": msg[:400],
                "raw_line": s,
                "source": str(lf),
            })

    return {
        "files_scanned": [str(f) for f in scanned_files],
        "source_time_hints": {"year": year_hint, "timezone": str(source_timezone) if source_timezone else None},
        "warnings": [f"Scanned {len(scanned_files)} of {len(files)} discovered log files."]
        if len(files) > len(scanned_files) else [],
        "total_events": len(events),
        "events": events,
    }


def query_systemd_journal(limit: int = 300) -> list[dict[str, Any]]:
    """Query live systemd journal via 'journalctl -o json' when running on systemd-based Linux."""
    if not shutil.which("journalctl"):
        return []
    try:
        proc = run_safe_subprocess(["journalctl", "-o", "json", "-n", str(limit), "--no-pager"], timeout=15)
        if proc.returncode != 0:
            return []
        events: list[dict[str, Any]] = []
        for line in proc.stdout.splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            usec = int(obj.get("__REALTIME_TIMESTAMP", 0) or 0)
            ts = datetime.fromtimestamp(usec / 1_000_000, tz=timezone.utc).isoformat() if usec else ""
            proc_name = obj.get("SYSLOG_IDENTIFIER") or obj.get("_COMM") or "systemd"
            msg = str(obj.get("MESSAGE", ""))
            cat, sev = _categorize_log_line(proc_name, msg)
            user, src_ip, f_note = _extract_forensic_fields(proc_name, msg, cat)
            events.append({
                "timestamp_utc": ts,
                "raw_ts": ts,
                "host": obj.get("_HOSTNAME", ""),
                "process": proc_name,
                "category": cat,
                "severity": sev,
                "user": user,
                "source_ip": src_ip,
                "forensic_note": f_note,
                "message": msg[:400],
                "raw_line": line[:500],
                "source": "systemd-journal",
            })
        return events
    except Exception:
        return []
