"""Live Linux System Triage Engine: OS, Hardware, Software, Processes, Drivers, Network, Trash, and Media."""

from __future__ import annotations

import getpass
import json
import os
import platform
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from app.security.forensic_security import calculate_file_hashes, run_safe_subprocess

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp"}
VIDEO_EXTS = {".mp4", ".mkv", ".avi", ".mov", ".webm"}
DOC_EXTS = {".pdf", ".docx", ".doc", ".xlsx", ".pptx", ".txt", ".md", ".csv"}


def get_linux_home_roots() -> list[Path]:
    """Return all user home directories on the system (/home/*, /root, or Path.home())."""
    roots: list[Path] = []
    seen: set[str] = set()
    home_dir = Path("/home")
    if home_dir.is_dir():
        for d in home_dir.iterdir():
            if d.is_dir() and str(d) not in seen:
                seen.add(str(d))
                roots.append(d)
    for extra in (Path("/root"), Path.home()):
        if extra.is_dir() and str(extra) not in seen:
            seen.add(str(extra))
            roots.append(extra)
    return roots


def collect_full_system_info() -> dict[str, str]:
    """Collect OS, kernel, hostname, timezone, uptime, boot time, CPU, RAM, and disk info."""
    info: dict[str, str] = {
        "hostname": platform.node(),
        "current_user": getpass.getuser(),
        "os": platform.system(),
        "kernel_release": platform.release(),
        "kernel_version": platform.version(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "distro": "Unknown",
        "timezone": "Unknown",
        "uptime": "Unknown",
        "boot_time_utc": "Unknown",
        "cpu_model": platform.processor() or "Unknown",
        "cpu_cores": str(os.cpu_count() or 1),
        "ram_total": "Unknown",
        "ram_available": "Unknown",
        "disk_summary": "Unknown",
    }

    os_rel = Path("/etc/os-release")
    if os_rel.is_file():
        for line in os_rel.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                info["distro"] = line.split("=", 1)[1].strip().strip('"')
                break

    tz_file = Path("/etc/timezone")
    if tz_file.is_file():
        info["timezone"] = tz_file.read_text(encoding="utf-8", errors="replace").strip()
    elif Path("/etc/localtime").is_symlink():
        info["timezone"] = str(Path("/etc/localtime").resolve()).split("zoneinfo/")[-1]

    uptime_f = Path("/proc/uptime")
    if uptime_f.is_file():
        try:
            secs = float(uptime_f.read_text().split()[0])
            td = timedelta(seconds=int(secs))
            info["uptime"] = str(td)
            info["boot_time_utc"] = (datetime.now(timezone.utc) - td).isoformat()
        except Exception:
            pass

    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name"):
                info["cpu_model"] = line.split(":", 1)[1].strip()
                break

    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                info["ram_total"] = f"{kb / (1024 * 1024):.2f} GB"
            elif line.startswith("MemAvailable:"):
                kb = int(line.split()[1])
                info["ram_available"] = f"{kb / (1024 * 1024):.2f} GB"

    try:
        usage = shutil.disk_usage(Path("/" if Path("/").exists() else Path.cwd()))
        info["disk_summary"] = f"{usage.free / (1024**3):.2f} GB free / {usage.total / (1024**3):.2f} GB total"
    except OSError:
        pass

    return info


def collect_installed_software(limit: int = 1500) -> list[dict[str, str]]:
    """Collect installed applications via dpkg-query, rpm, snap, or flatpak."""
    apps: list[dict[str, str]] = []
    if shutil.which("dpkg-query"):
        try:
            proc = run_safe_subprocess(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\n"], timeout=20)
            if proc.returncode == 0:
                for line in proc.stdout.splitlines()[:limit]:
                    parts = line.split("\t")
                    if len(parts) >= 2:
                        apps.append({"manager": "dpkg/apt", "name": parts[0], "version": parts[1], "arch": parts[2] if len(parts) > 2 else ""})
        except Exception:
            pass
    elif shutil.which("rpm"):
        try:
            proc = run_safe_subprocess(["rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"], timeout=20)
            if proc.returncode == 0:
                for line in proc.stdout.splitlines()[:limit]:
                    parts = line.split("\t")
                    if len(parts) >= 2:
                        apps.append({"manager": "rpm", "name": parts[0], "version": parts[1], "arch": parts[2] if len(parts) > 2 else ""})
        except Exception:
            pass

    if shutil.which("snap"):
        try:
            proc = run_safe_subprocess(["snap", "list"], timeout=10)
            if proc.returncode == 0:
                for line in proc.stdout.splitlines()[1:]:
                    cols = line.split()
                    if len(cols) >= 2:
                        apps.append({"manager": "snap", "name": cols[0], "version": cols[1], "arch": ""})
        except Exception:
            pass
    return apps


def collect_running_processes(limit: int = 500) -> list[dict[str, str]]:
    """Collect running Linux processes directly from /proc without modifying system state."""
    procs: list[dict[str, str]] = []
    proc_dir = Path("/proc")
    if proc_dir.is_dir():
        for entry in proc_dir.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
                cmdline_raw = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
                uid = ""
                ppid = ""
                for line in (entry / "status").read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("PPid:"):
                        ppid = line.split(":", 1)[1].strip()
                    elif line.startswith("Uid:"):
                        uid = line.split(":", 1)[1].strip().split()[0]
                procs.append({
                    "pid": entry.name,
                    "ppid": ppid,
                    "uid": uid,
                    "name": comm,
                    "cmdline": (cmdline_raw or f"[{comm}]")[:250],
                })
                if len(procs) >= limit:
                    break
            except OSError:
                continue
    return procs


def collect_kernel_drivers() -> list[dict[str, str]]:
    """Collect loaded Linux kernel drivers/modules from /proc/modules."""
    drivers: list[dict[str, str]] = []
    mod_file = Path("/proc/modules")
    if mod_file.is_file():
        for line in mod_file.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 4:
                drivers.append({
                    "module": parts[0],
                    "size_bytes": parts[1],
                    "ref_count": parts[2],
                    "used_by": parts[3].rstrip(","),
                    "state": parts[4] if len(parts) > 4 else "Live",
                })
    return drivers


def collect_live_network_state() -> list[dict[str, str]]:
    """Collect active interfaces and listening/established sockets via ip/ss."""
    items: list[dict[str, str]] = []
    if shutil.which("ip"):
        try:
            proc = run_safe_subprocess(["ip", "-j", "addr"], timeout=10)
            if proc.returncode == 0 and proc.stdout.strip():
                for iface in json.loads(proc.stdout):
                    addrs = [f"{a.get('local')}/{a.get('prefixlen')}" for a in iface.get("addr_info", [])]
                    items.append({
                        "kind": "Interface",
                        "name": iface.get("ifname", ""),
                        "state": iface.get("operstate", ""),
                        "mac": iface.get("address", ""),
                        "details": ", ".join(addrs) or "No IP",
                    })
        except Exception:
            pass
    if shutil.which("ss"):
        try:
            proc = run_safe_subprocess(["ss", "-tulnp"], timeout=10)
            if proc.returncode == 0:
                for line in proc.stdout.splitlines()[1:200]:
                    cols = line.split()
                    if len(cols) >= 5:
                        items.append({
                            "kind": f"Socket ({cols[0]})",
                            "name": cols[4],
                            "state": cols[1],
                            "mac": cols[5] if len(cols) > 5 else "",
                            "details": " ".join(cols[6:])[:140],
                        })
        except Exception:
            pass
    return items


def collect_trash_files(home_roots: list[Path] | None = None) -> list[dict[str, Any]]:
    """Parse freedesktop Trash/info/*.trashinfo for deleted user files."""
    roots = home_roots if home_roots is not None else get_linux_home_roots()
    deleted: list[dict[str, Any]] = []
    for home in roots:
        info_dir = home / ".local" / "share" / "Trash" / "info"
        files_dir = home / ".local" / "share" / "Trash" / "files"
        if not info_dir.is_dir():
            continue
        for tf in info_dir.glob("*.trashinfo"):
            orig_path = ""
            del_date = ""
            for line in tf.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("Path="):
                    orig_path = unquote(line.split("=", 1)[1].strip())
                elif line.startswith("DeletionDate="):
                    del_date = line.split("=", 1)[1].strip()
            payload_name = tf.name[: -len(".trashinfo")]
            payload_path = files_dir / payload_name
            size = 0
            sha256 = ""
            if payload_path.is_file():
                try:
                    size = payload_path.stat().st_size
                    if size <= 20 * 1024 * 1024:
                        sha256 = calculate_file_hashes(payload_path, ("sha256",))["sha256"]
                except OSError:
                    pass
            deleted.append({
                "user": home.name,
                "name": payload_name,
                "original_path": orig_path,
                "deletion_date": del_date,
                "size_bytes": size,
                "sha256": sha256,
                "trash_path": str(payload_path),
            })
    return deleted


_MEDIA_SKIP_DIRS = {
    "venv", ".venv", "env", "node_modules", "__pycache__", ".git",
    ".pytest_cache", "site-packages", "dist-packages", ".cache", ".tox",
}


def collect_user_media(home_roots: list[Path] | None = None, max_files: int = 1000) -> list[dict[str, Any]]:
    """Discover user images, videos, and documents (skipping dev/venv caches) with paths, timestamps, and hashes."""
    import os

    roots = home_roots if home_roots is not None else get_linux_home_roots()
    media: list[dict[str, Any]] = []
    subdirs = ("Pictures", "Downloads", "Documents", "Videos", "Desktop")
    for home in roots:
        for sub in subdirs:
            target = home / sub
            if not target.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(target):
                dirnames[:] = [d for d in dirnames if d not in _MEDIA_SKIP_DIRS and not d.startswith(".lfs-")]
                for fname in filenames:
                    if len(media) >= max_files:
                        return media
                    p = Path(dirpath) / fname
                    ext = p.suffix.lower()
                    if ext in IMAGE_EXTS:
                        kind = "Image"
                    elif ext in VIDEO_EXTS:
                        kind = "Video"
                    elif ext in DOC_EXTS:
                        kind = "Document"
                    else:
                        continue
                    try:
                        st = p.stat()
                        sha = calculate_file_hashes(p, ("sha256",))["sha256"] if st.st_size <= 25 * 1024 * 1024 else ""
                        media.append({
                            "user": home.name,
                            "kind": kind,
                            "name": p.name,
                            "folder": str(p.parent),
                            "full_path": str(p),
                            "size_bytes": st.st_size,
                            "modified_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                            "sha256": sha,
                        })
                    except OSError:
                        continue
    return media
