"""Read the fixed Linux user cron spool through desktop authorization."""

from __future__ import annotations

import os
import selectors
import subprocess
import sys
import tarfile
from io import BytesIO
from pathlib import PurePosixPath
from time import monotonic


_PKEXEC = "/usr/bin/pkexec"
_TAR = "/usr/bin/tar"
_TIMEOUT_BIN = "/usr/bin/timeout"
_MAX_ARCHIVE = 8 * 1024 * 1024
_MAX_FILE = 1024 * 1024
_TIMEOUT = 120


def _read_archive(command: list[str]) -> tuple[int, bytes, str]:
    contents = bytearray()
    errors = bytearray()
    deadline = monotonic() + _TIMEOUT
    with subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as process, selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ, contents)
        selector.register(process.stderr, selectors.EVENT_READ, errors)
        try:
            while selector.get_map():
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise TimeoutError
                for key, _ in selector.select(remaining):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                    elif key.data is contents:
                        if len(contents) + len(chunk) > _MAX_ARCHIVE:
                            raise ValueError("Protected cron output exceeded the scan limit.")
                        contents.extend(chunk)
                    else:
                        errors.extend(chunk[:max(0, 4096 - len(errors))])
            status = process.wait(timeout=max(0, deadline - monotonic()))
        finally:
            if process.poll() is None:
                try:
                    process.kill()
                except PermissionError:
                    # After elevation, the system timeout command limits the reader.
                    pass
    return status, bytes(contents), errors.decode(errors="replace").strip()


def read_protected_crontabs() -> tuple[dict[str, tuple[bytes, int]] | None, list[str]]:
    """Request one read of the fixed cron spool, then parse it as the desktop user."""
    if sys.platform != "linux" or not all(os.access(path, os.X_OK) for path in (_PKEXEC, _TAR, _TIMEOUT_BIN)):
        return None, ["Protected cron access needs pkexec, the system archive tools, and a Linux desktop authentication agent."]
    # Run the system tar binary with fixed arguments, emit only stdout, and never extract the archive.
    command = [
        _PKEXEC, "--disable-internal-agent", _TIMEOUT_BIN, "--kill-after=2s", "10s", _TAR, "--create", "--file=-",
        "--one-file-system", "--directory=/var/spool/cron", "--", "crontabs",
    ]
    try:
        status, archive, error = _read_archive(command)
        if status == 126:
            return None, ["Protected cron authorization was cancelled. Readable sources were scanned."]
        if status == 127:
            return None, ["Linux could not authorize protected cron access. Check the desktop authentication agent."]
        if status:
            return None, [f"Protected cron read failed: {error or status}"]
        files: dict[str, tuple[bytes, int]] = {}
        warnings = []
        with tarfile.open(fileobj=BytesIO(archive), mode="r:") as bundle:
            for member in bundle:
                parts = PurePosixPath(member.name).parts
                if len(parts) != 2 or parts[0] != "crontabs" or parts[1] in {".", ".."}:
                    continue
                if not member.isfile() or member.size > _MAX_FILE:
                    warnings.append(f"Skipped protected cron entry {parts[1]}: not a regular file within the scan limit.")
                    continue
                with bundle.extractfile(member) as source:
                    files[parts[1]] = (source.read(_MAX_FILE), int(member.mtime))
        return files, warnings
    except (TimeoutError, subprocess.TimeoutExpired):
        return None, ["Protected cron authorization or reading timed out. Readable sources were scanned."]
    except (OSError, ValueError, OverflowError, tarfile.TarError) as error:
        return None, [f"Protected cron read failed: {error}"]
