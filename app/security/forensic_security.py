"""Forensic security, path validation, safe subprocess execution, and hashing utilities."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Iterable, Sequence

from app.core.logging_config import get_logger

logger = get_logger("security")

SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(name: str, fallback: str = "artifact") -> str:
    """Sanitize an untrusted filename so it cannot traverse directories or inject control chars."""
    base = Path(name).name.strip()
    cleaned = SAFE_NAME_RE.sub("_", base).strip("._")
    return cleaned or fallback


def validate_safe_path(target: Path, allowed_root: Path) -> Path:
    """Ensure target resolves inside allowed_root to prevent path traversal."""
    resolved_root = allowed_root.resolve()
    resolved_target = target.resolve()
    try:
        resolved_target.relative_to(resolved_root)
    except ValueError as exc:
        raise PermissionError(
            f"Path '{resolved_target}' escapes allowed root '{resolved_root}'"
        ) from exc
    return resolved_target


def safe_extract_dir(base_extracted_dir: Path, case_id: str, module_name: str) -> Path:
    """Create and return an isolated working/extraction directory for a case and module."""
    safe_case = sanitize_filename(case_id, "case")
    safe_mod = sanitize_filename(module_name, "module")
    target = (base_extracted_dir / safe_case / safe_mod).resolve()
    validate_safe_path(target, base_extracted_dir)
    target.mkdir(parents=True, exist_ok=True)
    return target


def calculate_file_hashes(
    file_path: Path,
    algorithms: Iterable[str] = ("sha256", "md5", "sha1"),
    chunk_size: int = 1024 * 1024,
) -> dict[str, str]:
    """Compute cryptographic hashes for a file in read-only binary mode without modifying it."""
    algos = [a.lower() for a in algorithms]
    hashers = {algo: hashlib.new(algo) for algo in algos}
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            for h in hashers.values():
                h.update(chunk)
    return {algo: h.hexdigest() for algo, h in hashers.items()}


def calculate_bytes_hash(data: bytes, algorithm: str = "sha256") -> str:
    """Compute cryptographic hash of raw bytes."""
    return hashlib.new(algorithm.lower(), data).hexdigest()


def run_safe_subprocess(
    args: Sequence[str],
    timeout: int = 60,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Execute an external forensic tool safely using an explicit argument list (never shell=True)."""
    if not args:
        raise ValueError("Command argument list cannot be empty.")
    cmd_list = [str(a) for a in args]
    executable = shutil.which(cmd_list[0])
    if executable is None and not Path(cmd_list[0]).is_file():
        raise FileNotFoundError(f"Executable not found: {cmd_list[0]}")
    logger.info("Executing external tool: %s", cmd_list[0])
    return subprocess.run(
        cmd_list,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        cwd=str(cwd) if cwd else None,
    )


def create_working_copy(source_path: Path, working_dir: Path, case_id: str) -> Path:
    """Copy evidence to an isolated working directory so original evidence is never modified."""
    target_dir = safe_extract_dir(working_dir, case_id, "working_copies")
    dest = target_dir / sanitize_filename(source_path.name, "evidence.bin")
    counter = 1
    while dest.exists():
        dest = target_dir / f"{dest.stem}_{counter}{dest.suffix}"
        counter += 1
    shutil.copy2(source_path, dest)
    try:
        os.chmod(dest, 0o444)
    except OSError:
        pass
    return dest
