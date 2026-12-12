"""Module 05: Linux User Activity Forensics — Service & Parsers."""

from __future__ import annotations

import json
import re
import shutil
import struct
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.security.forensic_security import run_safe_subprocess
from app.models.forensic_models import TimelineEventModel
from modules.timeline.timeline_service import format_timeline_utc

UTMP_STRUCT = struct.Struct("<hi32s4s32s256shhiii4i20s")
UTMP_TYPES = {
    1: "RUN_LVL",
    2: "BOOT_TIME",
    5: "INIT_PROCESS",
    6: "LOGIN_PROCESS",
    7: "USER_PROCESS",
    8: "DEAD_PROCESS",
}
LASTLOG_STRUCT = struct.Struct("<I32s256s")

ZSH_EXT_RE = re.compile(r"^:\s*(\d+):\d+;(.*)$")
AUTH_SSH_OK_RE = re.compile(r"Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)")
AUTH_SSH_FAIL_RE = re.compile(r"Failed\s+(\S+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)")
AUTH_SUDO_RE = re.compile(r"sudo:\s+(\S+)\s*:.*USER=(\S+)\s*;\s*COMMAND=(.+)$")
AUTH_SU_RE = re.compile(r"su\[\d+\]:\s+.*\(to\s+(\S+)\)\s+(\S+)")
PAM_SESSION_RE = re.compile(r"pam_unix\(([^:]+):session\):\s+session\s+(opened|closed)\s+for\s+user\s+([^\s(]+)")


def _read_lines(path: Path, max_lines: int = 5000) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return [fh.readline() for _ in range(max_lines)]
    except OSError:
        return []


def analyze_user_activity(root_dir: Path) -> dict[str, Any]:
    """Reconstruct Linux user accounts, shell histories, auth/sudo/SSH records, and recent desktop files."""
    users: list[dict[str, Any]] = []
    shell_history: list[dict[str, Any]] = []
    auth_events: list[dict[str, Any]] = []
    recent_files: list[dict[str, Any]] = []
    warnings: list[str] = []

    # Group memberships
    group_map: dict[str, list[str]] = {}
    group_f = root_dir / "etc" / "group"
    if group_f.is_file():
        for line in group_f.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) >= 4 and parts[3]:
                for member in parts[3].split(","):
                    group_map.setdefault(member.strip(), []).append(parts[0])

    # Passwd
    passwd_f = root_dir / "etc" / "passwd"
    if passwd_f.is_file():
        for line in passwd_f.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) >= 7:
                uname = parts[0]
                users.append({
                    "username": uname,
                    "uid": parts[2],
                    "gid": parts[3],
                    "gecos": parts[4],
                    "home": parts[5],
                    "shell": parts[6],
                    "groups": ", ".join(group_map.get(uname, [])),
                })

    # Shell histories & recently-used.xbel
    home_candidates: list[tuple[str, Path]] = []
    if (root_dir / "root").is_dir():
        home_candidates.append(("root", root_dir / "root"))
    home_dir = root_dir / "home"
    if home_dir.is_dir():
        for ud in home_dir.iterdir():
            if ud.is_dir():
                home_candidates.append((ud.name, ud))
    # Also support passing a single user home directory directly
    if any((root_dir / f).is_file() for f in (".bash_history", ".zsh_history")):
        home_candidates.append((root_dir.name, root_dir))

    for uname, hpath in home_candidates:
        # Bash history (note: #1700000000 timestamp comments if HISTTIMEFORMAT was set)
        bh = hpath / ".bash_history"
        if bh.is_file():
            pending_ts = ""
            for idx, raw in enumerate(bh.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                s = raw.strip()
                if not s:
                    continue
                if s.startswith("#") and s[1:].isdigit():
                    try:
                        pending_ts = datetime.fromtimestamp(int(s[1:]), tz=timezone.utc).isoformat()
                        continue
                    except ValueError:
                        pass
                shell_history.append({
                    "user": uname,
                    "shell": "bash",
                    "line": idx,
                    "timestamp_utc": pending_ts,
                    "command": s,
                    "source": str(bh),
                    "note": "Recorded in history file (not proof of execution)",
                })
                pending_ts = ""

        # Zsh history
        zh = hpath / ".zsh_history"
        if zh.is_file():
            for idx, raw in enumerate(zh.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                s = raw.strip()
                if not s:
                    continue
                m = ZSH_EXT_RE.match(s)
                if m:
                    ts = datetime.fromtimestamp(int(m.group(1)), tz=timezone.utc).isoformat()
                    cmd = m.group(2)
                else:
                    ts = ""
                    cmd = s
                shell_history.append({
                    "user": uname,
                    "shell": "zsh",
                    "line": idx,
                    "timestamp_utc": ts,
                    "command": cmd,
                    "source": str(zh),
                    "note": "Recorded in history file (not proof of execution)",
                })

        # Fish history
        fh_path = hpath / ".local" / "share" / "fish" / "fish_history"
        if fh_path.is_file():
            cur_cmd = ""
            cur_ts = ""
            for idx, raw in enumerate(fh_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                s = raw.strip()
                if s.startswith("- cmd:"):
                    if cur_cmd:
                        shell_history.append({
                            "user": uname,
                            "shell": "fish",
                            "line": idx,
                            "timestamp_utc": cur_ts,
                            "command": cur_cmd,
                            "source": str(fh_path),
                            "note": "Recorded in history file (not proof of execution)",
                        })
                    cur_cmd = s[6:].strip()
                    cur_ts = ""
                elif s.startswith("when:") and s[5:].strip().isdigit():
                    cur_ts = datetime.fromtimestamp(int(s[5:].strip()), tz=timezone.utc).isoformat()
            if cur_cmd:
                shell_history.append({
                    "user": uname,
                    "shell": "fish",
                    "line": 0,
                    "timestamp_utc": cur_ts,
                    "command": cur_cmd,
                    "source": str(fh_path),
                    "note": "Recorded in history file (not proof of execution)",
                })

        # Desktop recently-used.xbel
        xbel = hpath / ".local" / "share" / "recently-used.xbel"
        if xbel.is_file():
            try:
                tree = ET.parse(xbel)
                for bm in tree.getroot().findall(".//bookmark"):
                    recent_files.append({
                        "user": uname,
                        "href": bm.attrib.get("href", ""),
                        "added": bm.attrib.get("added", ""),
                        "modified": bm.attrib.get("modified", ""),
                        "visited": bm.attrib.get("visited", ""),
                        "source": str(xbel),
                    })
            except ET.ParseError as exc:
                warnings.append(f"Failed to parse {xbel}: {exc}")

    # Auth logs (auth.log / secure)
    for log_name in ("auth.log", "secure"):
        lp = root_dir / "var" / "log" / log_name
        if lp.is_file():
            for raw in lp.read_text(encoding="utf-8", errors="replace").splitlines()[:5000]:
                first_field = raw.split(maxsplit=1)[0] if raw.strip() else ""
                ts_prefix = first_field if re.match(r"^\d{4}-\d{2}-\d{2}T", first_field) else raw[:15]
                if m := AUTH_SSH_OK_RE.search(raw):
                    auth_events.append({
                        "event_type": "SSH Login Success",
                        "user": m.group(2),
                        "source_ip": m.group(3),
                        "detail": f"Method={m.group(1)} Port={m.group(4)}",
                        "raw_ts": ts_prefix,
                        "source": str(lp),
                    })
                elif m := AUTH_SSH_FAIL_RE.search(raw):
                    auth_events.append({
                        "event_type": "SSH Login Failed",
                        "user": m.group(2),
                        "source_ip": m.group(3),
                        "detail": f"Method={m.group(1)} Port={m.group(4)}",
                        "raw_ts": ts_prefix,
                        "source": str(lp),
                    })
                elif m := AUTH_SUDO_RE.search(raw):
                    auth_events.append({
                        "event_type": "Sudo Command",
                        "user": m.group(1),
                        "source_ip": "local",
                        "detail": f"Target={m.group(2)} CMD={m.group(3).strip()}",
                        "raw_ts": ts_prefix,
                        "source": str(lp),
                    })
                elif m := AUTH_SU_RE.search(raw):
                    auth_events.append({
                        "event_type": "su Switch User",
                        "user": m.group(2),
                        "source_ip": "local",
                        "detail": f"Switched to {m.group(1)}",
                        "raw_ts": ts_prefix,
                        "source": str(lp),
                    })
                elif m := PAM_SESSION_RE.search(raw):
                    auth_events.append({
                        "event_type": f"Session {m.group(2).title()} ({m.group(1)})",
                        "user": m.group(3),
                        "source_ip": "local",
                        "detail": raw.strip()[:180],
                        "raw_ts": ts_prefix,
                        "source": str(lp),
                    })

    # Fallback to systemd journalctl when scanning live '/' and auth.log/secure yielded no events
    if not auth_events and root_dir == Path("/") and shutil.which("journalctl"):
        try:
            proc = run_safe_subprocess(
                ["journalctl", "-o", "json", "-n", "400", "--no-pager", "SYSLOG_FACILITY=10"],
                timeout=15,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    if not line.strip():
                        continue
                    obj = json.loads(line)
                    msg = str(obj.get("MESSAGE", ""))
                    usec = int(obj.get("__REALTIME_TIMESTAMP", 0) or 0)
                    ts = datetime.fromtimestamp(usec / 1_000_000, tz=timezone.utc).isoformat() if usec else ""
                    if m := AUTH_SSH_OK_RE.search(msg):
                        auth_events.append({"event_type": "SSH Login Success", "user": m.group(2), "source_ip": m.group(3), "detail": f"Method={m.group(1)} Port={m.group(4)}", "raw_ts": ts, "source": "journalctl"})
                    elif m := AUTH_SSH_FAIL_RE.search(msg):
                        auth_events.append({"event_type": "SSH Login Failed", "user": m.group(2), "source_ip": m.group(3), "detail": f"Method={m.group(1)} Port={m.group(4)}", "raw_ts": ts, "source": "journalctl"})
                    elif m := AUTH_SUDO_RE.search(msg):
                        auth_events.append({"event_type": "Sudo Command", "user": m.group(1), "source_ip": "local", "detail": f"Target={m.group(2)} CMD={m.group(3).strip()}", "raw_ts": ts, "source": "journalctl"})
                    elif m := AUTH_SU_RE.search(msg):
                        auth_events.append({"event_type": "su Switch User", "user": m.group(2), "source_ip": "local", "detail": f"Switched to {m.group(1)}", "raw_ts": ts, "source": "journalctl"})
                    elif m := PAM_SESSION_RE.search(msg):
                        auth_events.append({"event_type": f"Session {m.group(2).title()} ({m.group(1)})", "user": m.group(3), "source_ip": "local", "detail": msg[:180], "raw_ts": ts, "source": "journalctl"})
        except Exception:
            pass

    return {
        "users": users,
        "shell_history": shell_history,
        "auth_events": auth_events,
        "recent_files": recent_files,
        "utmp_records": parse_utmp_wtmp_btmp(root_dir),
        "lastlog_records": parse_lastlog(root_dir),
        "warnings": warnings,
    }


def user_activity_timeline_events(case_id: str, result: dict[str, Any]) -> list[TimelineEventModel]:
    """Keep timestamps from the evidence and retain unresolved auth timestamps separately."""
    events = []
    for row in result.get("auth_events", []):
        original = row.get("raw_ts", "")
        source = row.get("source", "")
        if not original:
            continue
        has_offset = bool(re.search(r"(?:Z|[+-]\d{2}:?\d{2})$", original))
        timestamp = format_timeline_utc(original) if source == "journalctl" or has_offset else ""
        detail = row.get("detail", "")
        address = row.get("source_ip", "")
        events.append(TimelineEventModel(
            case_id=case_id, source_module="user_activity", category=row["event_type"],
            timestamp_utc=timestamp, original_timestamp=original, timezone_info="UTC" if timestamp else "Unresolved",
            user=row.get("user", ""), source_ref=source,
            summary=" | ".join(part for part in (detail, f"Source IP: {address}" if address else "") if part),
        ))

    for row in result.get("shell_history", []):
        timestamp = format_timeline_utc(row.get("timestamp_utc") or "")
        if timestamp:
            events.append(TimelineEventModel(
                case_id=case_id, source_module="user_activity", category=f"Shell ({row['shell']})",
                timestamp_utc=timestamp, user=row.get("user", ""), source_ref=row.get("source", ""),
                summary=f"Recorded command: {row['command']}", notes=row.get("note", ""),
            ))
    for row in result.get("utmp_records", []):
        timestamp = format_timeline_utc(row.get("timestamp_utc") or "")
        if timestamp:
            events.append(TimelineEventModel(
                case_id=case_id, source_module="user_activity", category=f"{row['source_type']}: {row['record_type']}",
                timestamp_utc=timestamp, user=row.get("user", ""), source_ref=row.get("source_path", ""),
                summary=f"Terminal: {row.get('tty') or 'Unknown'} | Host: {row.get('host') or 'Unknown'} | PID: {row.get('pid', '')}",
            ))
    for row in result.get("lastlog_records", []):
        timestamp = format_timeline_utc(row.get("timestamp_utc") or "")
        if timestamp:
            events.append(TimelineEventModel(
                case_id=case_id, source_module="user_activity", category="Last Login",
                timestamp_utc=timestamp, user=f"UID {row['uid']}", source_ref=row.get("source_path", ""),
                summary=f"Terminal: {row.get('tty') or 'Unknown'} | Host: {row.get('host') or 'Unknown'}",
            ))
    return events


def parse_utmp_wtmp_btmp(root_dir: Path) -> list[dict[str, Any]]:
    """Parse Linux binary utmp, wtmp, and btmp login/boot/logout records (384-byte struct utmp)."""
    records: list[dict[str, Any]] = []
    candidates = [
        ("utmp", root_dir / "var" / "run" / "utmp"),
        ("utmp", root_dir / "run" / "utmp"),
        ("wtmp", root_dir / "var" / "log" / "wtmp"),
        ("btmp", root_dir / "var" / "log" / "btmp"),
    ]
    for kind, path in candidates:
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
            for off in range(0, len(data) - UTMP_STRUCT.size + 1, UTMP_STRUCT.size):
                unpacked = UTMP_STRUCT.unpack_from(data, off)
                ut_type, ut_pid, ut_line, _ut_id, ut_user, ut_host, _ex1, _ex2, _sess, tv_sec, _tv_usec = unpacked[:11]
                if ut_type == 0:
                    continue
                ts = datetime.fromtimestamp(tv_sec, tz=timezone.utc).isoformat() if tv_sec > 0 else ""
                records.append({
                    "source_type": kind,
                    "record_type": UTMP_TYPES.get(ut_type, f"TYPE_{ut_type}"),
                    "pid": ut_pid,
                    "user": ut_user.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                    "tty": ut_line.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                    "host": ut_host.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                    "timestamp_utc": ts,
                    "source_path": str(path),
                })
        except OSError:
            pass
    return records


def parse_lastlog(root_dir: Path) -> list[dict[str, Any]]:
    """Parse Linux /var/log/lastlog binary records (292-byte fixed records indexed by UID)."""
    ll_path = root_dir / "var" / "log" / "lastlog"
    if not ll_path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        data = ll_path.read_bytes()
        for uid, off in enumerate(range(0, len(data) - LASTLOG_STRUCT.size + 1, LASTLOG_STRUCT.size)):
            ll_time, ll_line, ll_host = LASTLOG_STRUCT.unpack_from(data, off)
            if ll_time == 0:
                continue
            out.append({
                "uid": uid,
                "timestamp_utc": datetime.fromtimestamp(ll_time, tz=timezone.utc).isoformat(),
                "tty": ll_line.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                "host": ll_host.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                "source_path": str(ll_path),
            })
    except OSError:
        pass
    return out
