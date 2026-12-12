"""Module 04: Linux Memory Forensics — Service (Volatility 3 + Native Dump Inspection)."""

from __future__ import annotations

import json
import re
import shutil
import struct
import sys
from pathlib import Path
from typing import Any

from app.security.forensic_security import calculate_file_hashes, run_safe_subprocess

LINUX_BANNER_RE = re.compile(rb"Linux version \d+\.\d+\.\d+[^\x00\r\n]{0,120}")
ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{6,}")
IOC_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IOC_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)


def identify_memory_dump(dump_path: Path, *, vol_path: str = "") -> dict[str, Any]:
    """Identify memory image format (LiME, ELF, RAW) and extract kernel banner if present."""
    size = dump_path.stat().st_size
    fmt = "RAW Memory Image"
    with open(dump_path, "rb") as fh:
        hdr = fh.read(64)
        if len(hdr) >= 4 and hdr[0:4] == b"EMiL":
            fmt = "LiME (Linux Memory Extractor)"
        elif len(hdr) >= 4 and hdr[0:4] == b"\x7fELF":
            fmt = "ELF Core / AVML Dump"

    banners: list[str] = []
    # Scan first 64 MB for Linux kernel version banner
    scan_limit = min(size, 64 * 1024 * 1024)
    with open(dump_path, "rb") as fh:
        chunk = fh.read(scan_limit)
        for m in LINUX_BANNER_RE.findall(chunk)[:5]:
            banners.append(m.decode("ascii", errors="replace"))

    hashes = calculate_file_hashes(dump_path, ("sha256",)) if size <= 512 * 1024 * 1024 else {}
    return {
        "path": str(dump_path),
        "size_bytes": size,
        "format": fmt,
        "kernel_banners": list(dict.fromkeys(banners)),
        "sha256": hashes.get("sha256", "Skipped (>512MB; hash via Acquisition)"),
        "volatility_available": _find_volatility_cmd(vol_path) is not None,
    }


def extract_memory_strings_and_iocs(dump_path: Path, max_bytes: int = 32 * 1024 * 1024) -> dict[str, Any]:
    """Extract printable strings and potential network/path indicators from a memory dump."""
    strings_found: list[str] = []
    ips: set[str] = set()
    urls: set[str] = set()
    suspicious_paths: set[str] = set()

    with open(dump_path, "rb") as fh:
        data = fh.read(max_bytes)
        for m in ASCII_STR_RE.findall(data):
            s = m.decode("ascii", errors="ignore")
            if len(strings_found) < 500:
                strings_found.append(s)
            for ip in IOC_IP_RE.findall(s):
                ips.add(ip)
            for u in IOC_URL_RE.findall(s):
                urls.add(u)
            if any(p in s for p in ("/tmp/", "/dev/shm/", "LD_PRELOAD", "/etc/ld.so.preload")):
                suspicious_paths.add(s[:160])

    return {
        "scanned_bytes": len(data),
        "sample_strings": strings_found[:250],
        "ips": sorted(ips)[:100],
        "urls": sorted(urls)[:100],
        "suspicious_indicators": sorted(suspicious_paths)[:100],
    }


def _find_volatility_cmd(vol_path: str = "") -> list[str] | None:
    """Locate Volatility 3 CLI ('vol'), venv 'vol', or fallback to 'python -m volatility3'."""
    vol_bin = vol_path if vol_path and Path(vol_path).is_file() else shutil.which("vol")
    if vol_bin:
        return [vol_bin]
    venv_candidates = [Path.home() / ".lfs-venv" / "bin" / "vol"]
    if Path("/home").is_dir():
        venv_candidates.extend(p / ".lfs-venv" / "bin" / "vol" for p in Path("/home").iterdir() if p.is_dir())
    for cand in venv_candidates:
        if cand.is_file():
            return [str(cand)]
    try:
        import volatility3  # noqa: F401
        return [sys.executable, "-m", "volatility3"]
    except ImportError:
        return None


def analyze_live_linux_memory() -> dict[str, Any]:
    """Inspect live Linux memory state via /proc/version, /proc/meminfo, /proc/iomem, /proc/modules, and /proc."""
    from modules.system_triage.triage_service import collect_kernel_drivers, collect_running_processes

    ver = Path("/proc/version").read_text(encoding="utf-8", errors="replace").strip() if Path("/proc/version").is_file() else "Unavailable (non-Linux host)"
    meminfo = Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines()[:15] if Path("/proc/meminfo").is_file() else []
    iomem = Path("/proc/iomem").read_text(encoding="utf-8", errors="replace").splitlines()[:30] if Path("/proc/iomem").is_file() else []
    procs = collect_running_processes(limit=300)
    drivers = collect_kernel_drivers()
    return {
        "kernel_version": ver,
        "meminfo": meminfo,
        "iomem": iomem,
        "processes": procs,
        "drivers": drivers,
    }


def check_volatility_readiness(vol_path: str = "") -> dict[str, Any]:
    """Check whether Volatility 3 is available and count installed Linux ISF symbol packs."""
    cmd = _find_volatility_cmd(vol_path)
    symbol_dirs = [
        Path.home() / ".local" / "share" / "volatility3" / "symbols" / "linux",
        Path("/usr/local/share/volatility3/symbols/linux"),
    ]
    try:
        import volatility3  # type: ignore
        symbol_dirs.append(Path(volatility3.__file__).resolve().parent / "symbols" / "linux")
    except ImportError:
        pass

    isf_files: list[str] = []
    for sd in symbol_dirs:
        if sd.is_dir():
            isf_files.extend(str(p.name) for p in sd.rglob("*.json*"))

    return {
        "available": cmd is not None,
        "command": " ".join(cmd) if cmd else "Not installed",
        "isf_count": len(isf_files),
        "isf_samples": isf_files[:10],
        "install_cmd": "pip install volatility3   (or run ./scripts/setup_linux.sh)",
    }


def run_volatility_plugin(dump_path: Path, plugin_name: str, *, vol_path: str = "") -> dict[str, Any]:
    """Run a Volatility 3 Linux plugin safely via 'vol' or 'python -m volatility3'."""
    cmd_prefix = _find_volatility_cmd(vol_path)
    if not cmd_prefix:
        return {
            "status": "Unavailable",
            "plugin": plugin_name,
            "rows": [],
            "error": "Volatility 3 ('vol') is not installed. Run: pip install volatility3 (or ./scripts/setup_linux.sh)",
        }
    try:
        proc = run_safe_subprocess(
            [*cmd_prefix, "-f", str(dump_path), "-r", "json", plugin_name],
            timeout=120,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "Volatility execution failed").strip()
            missing_symbols = "symbol_table_name" in err.lower()
            if missing_symbols:
                err += (
                    "\n\n[Explanation] Volatility 3 requires a real full Linux RAM dump (with kernel page tables) "
                    "AND a matching Linux ISF symbol pack (.json / .json.xz) inside ~/.local/share/volatility3/symbols/linux/.\n"
                    "For synthetic test dumps like sample_memory.lime, use 'Inspect Memory Dump'."
                )
            return {
                "status": "Partial / Symbol Missing" if missing_symbols else "Error",
                "plugin": plugin_name,
                "rows": [],
                "error": err[:1000],
            }
        parsed = json.loads(proc.stdout) if proc.stdout.strip() else []
        return {
            "status": "Completed",
            "plugin": plugin_name,
            "rows": parsed if isinstance(parsed, list) else [parsed],
            "error": "",
        }
    except Exception as exc:
        return {"status": "Error", "plugin": plugin_name, "rows": [], "error": str(exc)}
