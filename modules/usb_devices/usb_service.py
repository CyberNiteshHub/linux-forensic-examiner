"""Module 06: USB & External Device Forensics — Service & Parsers."""

from __future__ import annotations

import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.security.forensic_security import run_safe_subprocess

USB_NEW_RE = re.compile(r"usb\s+([\d\-\.]+):\s+New USB device found,\s+idVendor=([0-9a-fA-F]{4}),\s+idProduct=([0-9a-fA-F]{4})")
USB_PROD_RE = re.compile(r"usb\s+([\d\-\.]+):\s+Product:\s+(.+)$")
USB_MFR_RE = re.compile(r"usb\s+([\d\-\.]+):\s+Manufacturer:\s+(.+)$")
USB_SER_RE = re.compile(r"usb\s+([\d\-\.]+):\s+SerialNumber:\s+(.+)$")
MOUNT_RE = re.compile(r"Mounted\s+(/dev/\S+)\s+at\s+(\S+)", re.I)


def parse_usb_artifacts(root_or_log: Path) -> list[dict[str, Any]]:
    """Parse USB device connection artifacts from Linux logs (syslog/kern.log/dmesg/messages)."""
    log_files: list[Path] = []
    if root_or_log.is_file():
        log_files.append(root_or_log)
    elif root_or_log.is_dir():
        for rel in ("var/log/syslog", "var/log/kern.log", "var/log/messages", "var/log/dmesg"):
            p = root_or_log / rel
            if p.is_file():
                log_files.append(p)
        # Also allow direct log directory
        for name in ("syslog", "kern.log", "messages", "dmesg"):
            p = root_or_log / name
            if p.is_file() and p not in log_files:
                log_files.append(p)

    devices_by_bus: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for lf in log_files:
        _parse_usb_lines(lf.read_text(encoding="utf-8", errors="replace").splitlines(), str(lf), devices_by_bus, results)

    # Fallback to systemd kernel journal (journalctl -k) when scanning live /var/log
    if not results and str(root_or_log).endswith("log") and shutil.which("journalctl"):
        try:
            proc = run_safe_subprocess(["journalctl", "-k", "-o", "json", "-n", "1000", "--no-pager"], timeout=15)
            if proc.returncode == 0:
                lines_with_ts: list[str] = []
                for raw in proc.stdout.splitlines():
                    if not raw.strip():
                        continue
                    obj = json.loads(raw)
                    usec = int(obj.get("__REALTIME_TIMESTAMP", 0) or 0)
                    ts = datetime.fromtimestamp(usec / 1_000_000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if usec else ""
                    msg = str(obj.get("MESSAGE", ""))
                    if "usb" in msg.lower():
                        lines_with_ts.append(f"{ts} {msg}")
                _parse_usb_lines(lines_with_ts, "journalctl -k", devices_by_bus, results, iso_ts=True)
        except Exception:
            pass

    return results


def _parse_usb_lines(
    lines: list[str],
    source_label: str,
    devices_by_bus: dict[str, dict[str, Any]],
    results: list[dict[str, Any]],
    iso_ts: bool = False,
) -> None:
    for line in lines:
        ts = line[:19].strip() if iso_ts else (line[:15].strip() if len(line) > 15 and not line.startswith("[") else "")
        if m := USB_NEW_RE.search(line):
            bus_id, vid, pid = m.group(1), m.group(2), m.group(3)
            rec = {
                "device_name": f"USB {bus_id}",
                "vendor_id": vid,
                "product_id": pid,
                "serial": "-",
                "manufacturer": "-",
                "filesystem": "-",
                "uuid": "-",
                "mount_point": "-",
                "timestamps": ts or "Not preserved in log line",
                "source": source_label,
                "confidence": "Kernel log observation (first/last connect not guaranteed if rotated)",
            }
            devices_by_bus[bus_id] = rec
            results.append(rec)
        elif m := USB_PROD_RE.search(line):
            bus_id, prod = m.group(1), m.group(2).strip()
            if bus_id in devices_by_bus:
                devices_by_bus[bus_id]["device_name"] = prod
        elif m := USB_MFR_RE.search(line):
            bus_id, mfr = m.group(1), m.group(2).strip()
            if bus_id in devices_by_bus:
                devices_by_bus[bus_id]["manufacturer"] = mfr
        elif m := USB_SER_RE.search(line):
            bus_id, ser = m.group(1), m.group(2).strip()
            if bus_id in devices_by_bus:
                devices_by_bus[bus_id]["serial"] = ser


def detect_live_usb_devices() -> list[dict[str, Any]]:
    """Query live Linux USB devices via /sys/bus/usb/devices (sysfs) and lsblk."""
    results: list[dict[str, Any]] = []

    # 1. Pure-Python sysfs USB enumeration (/sys/bus/usb/devices/*)
    sysfs_usb = Path("/sys/bus/usb/devices")
    if sysfs_usb.is_dir():
        for dev_dir in sorted(sysfs_usb.iterdir()):
            vid_f = dev_dir / "idVendor"
            pid_f = dev_dir / "idProduct"
            if not (vid_f.is_file() and pid_f.is_file()):
                continue
            try:
                vid = vid_f.read_text(encoding="utf-8", errors="replace").strip()
                pid = pid_f.read_text(encoding="utf-8", errors="replace").strip()
                prod = (dev_dir / "product").read_text(encoding="utf-8", errors="replace").strip() if (dev_dir / "product").is_file() else dev_dir.name
                mfr = (dev_dir / "manufacturer").read_text(encoding="utf-8", errors="replace").strip() if (dev_dir / "manufacturer").is_file() else ""
                ser = (dev_dir / "serial").read_text(encoding="utf-8", errors="replace").strip() if (dev_dir / "serial").is_file() else ""
                dclass = (dev_dir / "bDeviceClass").read_text(encoding="utf-8", errors="replace").strip() if (dev_dir / "bDeviceClass").is_file() else ""
                class_map = {"00": "Interface-defined", "03": "HID (Mouse/Keyboard)", "08": "Mass Storage", "09": "USB Hub", "e0": "Wireless/Bluetooth"}
                class_label = class_map.get(dclass.lower(), f"Class 0x{dclass}" if dclass else "USB Device")
                results.append({
                    "device_name": f"{prod or dev_dir.name} [{class_label}]",
                    "vendor_id": vid,
                    "product_id": pid,
                    "serial": ser or "(not exposed by device)",
                    "manufacturer": mfr or "(not exposed by device)",
                    "filesystem": "N/A (Non-storage)" if dclass != "08" else "Pending mount check",
                    "uuid": "-",
                    "mount_point": "-",
                    "timestamps": "Currently connected (sysfs)",
                    "source": str(dev_dir),
                    "confidence": "Live USB hardware state via Linux sysfs",
                })
            except OSError:
                continue

    # 2. Storage block USB devices via lsblk
    if shutil.which("lsblk"):
        try:
            proc = run_safe_subprocess(
                ["lsblk", "-J", "-o", "NAME,TRAN,SIZE,FSTYPE,UUID,MOUNTPOINT,MODEL,SERIAL,VENDOR"],
                timeout=10,
            )
            if proc.returncode == 0:
                data = json.loads(proc.stdout)
                for dev in data.get("blockdevices", []):
                    if dev.get("tran") == "usb" or "usb" in str(dev).lower():
                        results.append({
                            "device_name": dev.get("model") or dev.get("name", ""),
                            "vendor_id": dev.get("vendor", ""),
                            "product_id": "",
                            "serial": dev.get("serial", ""),
                            "manufacturer": dev.get("vendor", ""),
                            "filesystem": dev.get("fstype", ""),
                            "uuid": dev.get("uuid", ""),
                            "mount_point": dev.get("mountpoint", ""),
                            "timestamps": "Currently connected (live query)",
                            "source": "lsblk (live)",
                            "confidence": "Live hardware state only; historical timestamps not available",
                        })
        except Exception:
            pass
    return results
