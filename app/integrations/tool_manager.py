"""Operating system, hardware resource, and external forensic tool detection."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from app.models.forensic_models import ToolAvailability, ToolStatusModel


@dataclass(frozen=True)
class ToolSpec:
    name: str
    binary: str
    category: str
    required: bool
    version_args: tuple[str, ...]
    install_hint: str
    notes: str = ""


TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec("Sleuth Kit (fls)", "fls", "File System", False, ("-V",), "sudo apt install sleuthkit", "Required for raw/DD/E01 filesystem enumeration"),
    ToolSpec("Sleuth Kit (mmls)", "mmls", "File System", False, ("-V",), "sudo apt install sleuthkit", "Partition table inspection (MBR/GPT)"),
    ToolSpec("ewf-tools (ewfinfo)", "ewfinfo", "File System / Acquisition", False, ("-V",), "sudo apt install ewf-tools", "E01 Expert Witness format metadata"),
    ToolSpec("Volatility 3", "vol", "Memory Forensics", False, ("--help",), "pip install volatility3", "Linux memory dump analysis"),
    ToolSpec("ExifTool", "exiftool", "Metadata", False, ("-ver",), "sudo apt install libimage-exiftool-perl", "Deep EXIF/PDF/Document metadata"),
    ToolSpec("YARA", "yara", "Malware", False, ("--version",), "sudo apt install yara", "YARA rule scanning"),
    ToolSpec("TShark", "tshark", "Network", False, ("--version",), "sudo apt install tshark", "Deep packet dissection"),
    ToolSpec("Zeek", "zeek", "Network", False, ("--version",), "sudo apt install zeek", "Network protocol log generation"),
    ToolSpec("Plaso (log2timeline)", "log2timeline.py", "Timeline", False, ("--version",), "sudo apt install plaso-tools", "Super-timeline generation"),
    ToolSpec("Steghide", "steghide", "Steganography", False, ("--version",), "sudo apt install steghide", "JPEG/BMP steganography detection"),
    ToolSpec("zsteg", "zsteg", "Steganography", False, ("--version",), "gem install zsteg", "PNG/BMP LSB steganography"),
    ToolSpec("Binwalk", "binwalk", "Steganography / Firmware", False, ("--help",), "sudo apt install binwalk", "Embedded file & signature extraction"),
    ToolSpec("PhotoRec", "photorec", "File Carving", False, ("/version",), "sudo apt install testdisk", "File carving"),
    ToolSpec("TestDisk", "testdisk", "Partition Recovery", False, ("/version",), "sudo apt install testdisk", "Partition recovery"),
    ToolSpec("AVML", "avml", "Memory Acquisition", False, ("--help",), "Download AVML release from Microsoft GitHub", "Live Linux RAM acquisition"),
    ToolSpec("readelf", "readelf", "Malware / ELF", False, ("--version",), "sudo apt install binutils", "ELF binary inspection"),
    ToolSpec("objdump", "objdump", "Malware / ELF", False, ("--version",), "sudo apt install binutils", "Binary disassembly / sections"),
    ToolSpec("strings", "strings", "Malware / Metadata", False, ("--version",), "sudo apt install binutils", "Printable string extraction"),
    ToolSpec("ClamAV (clamscan)", "clamscan", "Malware", False, ("--version",), "sudo apt install clamav", "Optional AV signature scanning"),
    ToolSpec("journalctl", "journalctl", "Linux Logs", False, ("--version",), "Built into systemd-based Linux", "Systemd binary journal inspection"),
)


def detect_system_environment() -> dict[str, str]:
    """Collect OS, Linux distribution, kernel, Python, CPU, memory, and disk info."""
    info: dict[str, str] = {
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "hostname": platform.node(),
        "python_version": sys.version.split()[0],
        "python_executable": sys.executable,
        "distro": "Unknown",
        "cpu_count": str(os.cpu_count() or 1),
        "disk_free_gb": "Unknown",
        "memory_total_gb": "Unknown",
    }

    # Linux distro detection
    os_rel = Path("/etc/os-release")
    if os_rel.is_file():
        try:
            lines = os_rel.read_text(encoding="utf-8", errors="replace").splitlines()
            kv = {}
            for line in lines:
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip().strip('"')
            info["distro"] = kv.get("PRETTY_NAME") or kv.get("NAME") or "Linux"
        except OSError:
            pass
    elif info["os"] == "Windows":
        info["distro"] = f"Windows {platform.release()} (Host Dev / Shared Folder)"

    # Disk space
    try:
        usage = shutil.disk_usage(Path.cwd())
        info["disk_free_gb"] = f"{usage.free / (1024 ** 3):.2f} GB free / {usage.total / (1024 ** 3):.2f} GB total"
    except OSError:
        pass

    # Memory info (Linux /proc/meminfo or fallback)
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        try:
            for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    info["memory_total_gb"] = f"{kb / (1024 * 1024):.2f} GB"
                    break
        except (OSError, ValueError):
            pass

    return info


def check_python_libraries() -> dict[str, str]:
    """Verify availability and versions of key Python forensic libraries."""
    libs = ("PySide6", "pydantic", "reportlab", "scapy", "PIL", "pypdf", "docx", "cryptography", "sqlite3")
    status: dict[str, str] = {}
    for mod in libs:
        try:
            imported = __import__(mod)
            ver = getattr(imported, "__version__", getattr(imported, "sqlite_version", "Installed"))
            status[mod] = str(ver)
        except ImportError:
            status[mod] = "Not Installed"
    return status


def detect_external_tools(custom_paths: dict[str, str] | None = None) -> list[ToolStatusModel]:
    """Detect installed external forensic binaries and their versions."""
    custom_paths = custom_paths or {}
    results: list[ToolStatusModel] = []
    for spec in TOOL_SPECS:
        override = custom_paths.get(spec.binary, "").strip()
        found_path = override if override and Path(override).is_file() else shutil.which(spec.binary)
        if not found_path and spec.binary == "vol":
            venv_cands = [Path.home() / ".lfs-venv" / "bin" / "vol"]
            if Path("/home").is_dir():
                venv_cands.extend(p / ".lfs-venv" / "bin" / "vol" for p in Path("/home").iterdir() if p.is_dir())
            for vc in venv_cands:
                if vc.is_file():
                    found_path = str(vc)
                    break
        if not found_path:
            results.append(
                ToolStatusModel(
                    name=spec.name,
                    binary=spec.binary,
                    category=spec.category,
                    required=spec.required,
                    status=ToolAvailability.UNAVAILABLE.value,
                    version="",
                    path="",
                    install_hint=spec.install_hint,
                    notes=spec.notes,
                )
            )
            continue

        version_text = "Detected"
        status = ToolAvailability.AVAILABLE.value
        try:
            proc = subprocess.run(
                [found_path, *spec.version_args],
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if proc.returncode:
                status = ToolAvailability.PARTIAL.value
                version_text = f"Version check exited with code {proc.returncode}"
            else:
                combined = (proc.stdout or proc.stderr or "").strip().splitlines()
                if combined:
                    version_text = combined[0][:100]
        except Exception:
            status = ToolAvailability.PARTIAL.value
            version_text = "Installed (version query failed)"

        results.append(
            ToolStatusModel(
                name=spec.name,
                binary=spec.binary,
                category=spec.category,
                required=spec.required,
                status=status,
                version=version_text,
                path=found_path,
                install_hint=spec.install_hint,
                notes=spec.notes,
            )
        )
    return results
