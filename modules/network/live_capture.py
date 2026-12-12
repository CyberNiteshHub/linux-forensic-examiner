"""Bounded live packet capture with desktop authorization when needed."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from modules.network.network_service import analyze_pcap


_DUMPCAP = "/usr/bin/dumpcap"
_PKEXEC = "/usr/bin/pkexec"
_SECONDS = 10
_MAX_PACKETS = 500
_PERMISSION_MESSAGES = (
    "permission denied", "operation not permitted", "don't have permission", "not have permission",
    "insufficient permission",
)


class CaptureAuthorizationCancelled(InterruptedError):
    """The user dismissed the Linux authentication dialog."""


def _capture_with_dumpcap(
    capture_file: Path, interface: str, progress: Callable[[int, str], None]
) -> str:
    if sys.platform != "linux":
        raise RuntimeError("Live capture requires packet capture permission on this system.")
    if not os.access(_DUMPCAP, os.F_OK):
        raise RuntimeError("Live capture needs Wireshark's dumpcap tool. On Kali, install the tshark package and try again.")
    if not interface:
        raise RuntimeError("No local network interface is available for live capture.")
    socket.if_nametoindex(interface)

    # The elevated command receives a fixed packet/duration limit and writes to
    # stdout. The desktop app owns the output file and parses it without elevation.
    command = [
        _DUMPCAP, "-q", "-p", "-i", interface, "-a", f"duration:{_SECONDS}",
        "-c", str(_MAX_PACKETS), "-P", "-w", "-",
    ]

    def run(args: list[str], timeout: int) -> subprocess.CompletedProcess[bytes]:
        with capture_file.open("wb") as output:
            return subprocess.run(
                args, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.PIPE,
                env={**os.environ, "LC_ALL": "C"}, timeout=timeout,
            )

    try:
        result = run(command, _SECONDS + 5)
    except PermissionError:
        pass
    else:
        if result.returncode == 0:
            return "dumpcap"
        message = result.stderr.decode(errors="replace").strip()
        if not any(reason in message.lower() for reason in _PERMISSION_MESSAGES):
            raise RuntimeError(message or f"dumpcap exited with status {result.returncode}.")
    if not os.access(_PKEXEC, os.X_OK):
        raise RuntimeError("Desktop authorization is unavailable. On Kali, install pkexec and try again.")

    progress(35, "Waiting for the Linux authorization dialog...")
    try:
        result = run([_PKEXEC, "--disable-internal-agent", *command], 120)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Live capture authorization timed out. Try again and complete the Linux dialog.") from exc
    message = result.stderr.decode(errors="replace").strip()
    if result.returncode == 126:
        raise CaptureAuthorizationCancelled("Live capture authorization was cancelled.")
    if result.returncode == 127:
        raise RuntimeError(
            "Linux could not authorize live capture. Make sure a Polkit authentication agent is running "
            f"in your desktop session.\n{message}".rstrip()
        )
    if result.returncode:
        raise RuntimeError(message or f"dumpcap exited with status {result.returncode}.")
    return "dumpcap (Polkit)"


def capture_live_packets(working_dir: Path, progress: Callable[[int, str], None]) -> dict[str, Any]:
    """Capture once on the current interface and publish only a parsed, user-owned PCAP."""
    try:
        from scapy.all import conf, sniff, wrpcap
        from scapy.error import Scapy_Exception
    except ImportError as exc:
        raise RuntimeError("Live Capture requires Scapy. Run the Linux setup and try again.") from exc

    working_dir.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".live-capture-", dir=working_dir) as temp:
        capture_file = Path(temp) / "capture.pcap"
        capture_file.touch(mode=0o600)
        interface = getattr(conf.iface, "network_name", str(conf.iface or ""))
        progress(20, "Starting live capture (up to 10 seconds)...")
        try:
            packets = sniff(timeout=_SECONDS, count=_MAX_PACKETS, promisc=False)
        except (PermissionError, Scapy_Exception) as exc:
            if not isinstance(exc, PermissionError) and not any(
                reason in str(exc).lower() for reason in _PERMISSION_MESSAGES
            ):
                raise
            engine = _capture_with_dumpcap(capture_file, interface, progress)
        else:
            if not packets:
                raise RuntimeError("No packets were captured in 10 seconds. The interface may be idle.")
            wrpcap(str(capture_file), packets)
            engine = "Scapy"

        progress(75, "Analyzing captured packets...")
        result = analyze_pcap(capture_file, max_packets=_MAX_PACKETS)
        if result.get("error"):
            raise RuntimeError(result["error"])
        if not result["total_packets"]:
            raise RuntimeError("No packets were captured in 10 seconds. The interface may be idle.")

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        final_path = working_dir / f"live_capture_{stamp}.pcap"
        capture_file.replace(final_path)
    result.update(captured_path=str(final_path), capture_interface=interface, capture_engine=engine)
    return result
