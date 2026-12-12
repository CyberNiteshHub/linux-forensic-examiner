"""Module 08: Linux File & Metadata Forensics — Service."""

from __future__ import annotations

import json
import math
import shutil
import stat
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.security.forensic_security import calculate_file_hashes, run_safe_subprocess

MAGIC_SIGNATURES: list[tuple[bytes, str, set[str]]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG Image", {".png"}),
    (b"\xff\xd8\xff", "JPEG Image", {".jpg", ".jpeg"}),
    (b"GIF87a", "GIF Image", {".gif"}),
    (b"GIF89a", "GIF Image", {".gif"}),
    (b"BM", "BMP Image", {".bmp"}),
    (b"II*\x00", "TIFF Image", {".tif", ".tiff"}),
    (b"MM\x00*", "TIFF Image", {".tif", ".tiff"}),
    (b"%PDF-", "PDF Document", {".pdf"}),
    (b"PK\x03\x04", "ZIP / Office OpenXML", {".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".jar", ".apk"}),
    (b"\x7fELF", "ELF Executable/Library", {"", ".so", ".elf", ".bin", ".o"}),
    (b"\x1f\x8b\x08", "GZIP Archive", {".gz", ".tgz"}),
    (b"BZh", "BZIP2 Archive", {".bz2", ".tbz2"}),
    (b"\xfd7zXZ\x00", "XZ Archive", {".xz", ".txz"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive", {".7z"}),
    (b"Rar!\x1a\x07", "RAR Archive", {".rar"}),
    (b"SQLite format 3\x00", "SQLite 3 Database", {".sqlite", ".db", ".sqlite3"}),
    (b"ID3", "MP3 Audio", {".mp3"}),
    (b"OggS", "OGG Media", {".ogg", ".oga", ".ogv", ".opus"}),
    (b"fLaC", "FLAC Audio", {".flac"}),
    (b"\x1a\x45\xdf\xa3", "Matroska / WebM Video", {".mkv", ".webm"}),
    (b"#!", "Executable Script", {"", ".sh", ".py", ".pl", ".rb", ".bash", ".zsh"}),
]


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 to 8.0 bits/byte)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 4)


def detect_magic(header: bytes, ext: str) -> tuple[str, bool]:
    ext_l = ext.lower()
    if len(header) >= 12 and header[:4] == b"RIFF":
        if header[8:12] == b"WEBP":
            return "WebP Image", bool(ext_l and ext_l != ".webp")
        if header[8:12] == b"WAVE":
            return "WAV Audio", bool(ext_l and ext_l != ".wav")
        if header[8:12] == b"AVI ":
            return "AVI Video", bool(ext_l and ext_l != ".avi")
    if len(header) >= 12 and header[4:8] == b"ftyp":
        return "MP4 / QuickTime Media", bool(ext_l and ext_l not in {".mp4", ".m4v", ".m4a", ".mov", ".3gp", ".heic"})
    for sig, label, valid_exts in MAGIC_SIGNATURES:
        if header.startswith(sig):
            mismatch = bool(ext_l and ext_l not in valid_exts)
            return label, mismatch
    return "Unknown / Text / Raw", False


def _gps_to_deg(vals) -> float | None:
    try:
        d, m, s = [float(x) for x in vals]
        return round(d + m / 60.0 + s / 3600.0, 6)
    except Exception:
        return None


def inspect_file_metadata(file_path: Path, *, exiftool_path: str = "") -> dict[str, Any]:
    """Extract hashes, magic signature, entropy, POSIX stats, EXIF/GPS, PDF, DOCX, and ExifTool metadata."""
    st = file_path.lstat()
    hashes = calculate_file_hashes(file_path, ("md5", "sha1", "sha256", "sha512"))
    with open(file_path, "rb") as fh:
        sample = fh.read(1024 * 1024)
    magic_type, ext_mismatch = detect_magic(sample[:32], file_path.suffix)
    entropy = shannon_entropy(sample)

    meta: dict[str, Any] = {
        "name": file_path.name,
        "path": str(file_path),
        "size_bytes": st.st_size,
        "inode": st.st_ino,
        "perms": stat.filemode(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mtime_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
        "ctime_utc": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat(),
        "atime_utc": datetime.fromtimestamp(st.st_atime, tz=timezone.utc).isoformat(),
        "timestamp_note": "Linux filesystems do not universally preserve file birth/creation time.",
        "magic_type": magic_type,
        "extension_mismatch": ext_mismatch,
        "entropy": entropy,
        "hashes": hashes,
        "embedded_metadata": {},
        "gps": {},
    }

    # Image EXIF via Pillow
    if magic_type in ("JPEG Image", "PNG Image"):
        try:
            from PIL import Image, ExifTags  # type: ignore

            with Image.open(file_path) as img:
                meta["embedded_metadata"]["image_size"] = f"{img.width}x{img.height}"
                meta["embedded_metadata"]["image_mode"] = img.mode
                exif = img.getexif()
                if exif:
                    for tag_id, val in exif.items():
                        tag = ExifTags.TAGS.get(tag_id, str(tag_id))
                        meta["embedded_metadata"][f"EXIF:{tag}"] = str(val)[:160]
                    gps_ifd = exif.get_ifd(0x8825) if hasattr(exif, "get_ifd") else None
                    if gps_ifd:
                        lat = _gps_to_deg(gps_ifd.get(2))
                        lon = _gps_to_deg(gps_ifd.get(4))
                        if lat is not None and lon is not None:
                            if gps_ifd.get(1) == "S":
                                lat = -lat
                            if gps_ifd.get(3) == "W":
                                lon = -lon
                            meta["gps"] = {"latitude": lat, "longitude": lon}
        except Exception:
            pass

    # PDF metadata via pypdf
    if magic_type == "PDF Document":
        try:
            from pypdf import PdfReader  # type: ignore

            reader = PdfReader(str(file_path))
            meta["embedded_metadata"]["pdf_pages"] = len(reader.pages)
            if reader.metadata:
                for k, v in reader.metadata.items():
                    meta["embedded_metadata"][f"PDF:{k}"] = str(v)[:160]
        except Exception:
            pass

    # Office OpenXML (.docx / .xlsx / .pptx) core.xml metadata
    if file_path.suffix.lower() in {".docx", ".xlsx", ".pptx"}:
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                if "docProps/core.xml" in zf.namelist():
                    root = ET.fromstring(zf.read("docProps/core.xml"))
                    for elem in root:
                        tag_name = elem.tag.split("}", 1)[-1]
                        if elem.text and elem.text.strip():
                            meta["embedded_metadata"][f"Office:{tag_name}"] = elem.text.strip()[:160]
        except Exception:
            pass
        if file_path.suffix.lower() == ".docx":
            try:
                import docx  # type: ignore

                doc = docx.Document(str(file_path))
                cp = doc.core_properties
                for field in ("author", "title", "subject", "last_modified_by", "created", "modified"):
                    val = getattr(cp, field, None)
                    if val and f"Office:{field}" not in meta["embedded_metadata"]:
                        meta["embedded_metadata"][f"DOCX:{field}"] = str(val)
            except Exception:
                pass

    # Optional ExifTool enrichment
    tool = exiftool_path if exiftool_path and Path(exiftool_path).is_file() else shutil.which("exiftool")
    if tool:
        try:
            proc = run_safe_subprocess([tool, "-j", str(file_path)], timeout=15)
            if proc.returncode == 0 and proc.stdout.strip():
                arr = json.loads(proc.stdout)
                if arr and isinstance(arr, list):
                    for k, v in arr[0].items():
                        meta["embedded_metadata"][f"ExifTool:{k}"] = str(v)[:160]
        except Exception:
            pass

    return meta


def extract_quick_preview(file_path: Path) -> dict[str, str]:
    """Safely extract a lightweight preview (text/PDF excerpt) without modifying the file."""
    if not file_path.is_file():
        return {"kind": "missing", "text": "File not accessible."}
    suf = file_path.suffix.lower()
    if suf in {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"}:
        return {"kind": "image", "text": ""}
    if suf == ".pdf":
        try:
            from pypdf import PdfReader  # type: ignore

            reader = PdfReader(str(file_path))
            pages_txt = []
            for idx, page in enumerate(reader.pages[:2], start=1):
                t = (page.extract_text() or "").strip()
                if t:
                    pages_txt.append(f"--- Page {idx} ---\n{t[:1200]}")
            return {
                "kind": "pdf",
                "text": "\n\n".join(pages_txt) or f"PDF ({len(reader.pages)} pages, no extractable text / scanned image).",
            }
        except Exception as exc:
            return {"kind": "pdf", "text": f"PDF preview unavailable: {exc}"}
    if suf in {".txt", ".md", ".log", ".py", ".sh", ".json", ".csv", ".conf", ".ini", ".yaml", ".yml", ".xml", ".html"}:
        try:
            with file_path.open("rb") as source:
                raw = source.read(4096)
            return {"kind": "text", "text": raw.decode("utf-8", errors="replace")}
        except Exception as exc:
            return {"kind": "text", "text": f"Cannot read text: {exc}"}
    return {"kind": "binary", "text": f"File: {file_path.name}\nSize: {file_path.stat().st_size:,} bytes\nClick 'Inspect Selected File' to view full hashes, magic signature, entropy, and ExifTool metadata."}


def find_duplicate_files(directory: Path, max_files: int = 5000) -> list[dict[str, Any]]:
    """Detect duplicate files in a directory by grouping by size first, then SHA-256 digest."""
    by_size: dict[int, list[Path]] = {}
    scanned = 0
    for p in directory.rglob("*"):
        if scanned >= max_files:
            break
        if p.is_file() and not p.is_symlink():
            try:
                sz = p.stat().st_size
                if sz > 0:
                    by_size.setdefault(sz, []).append(p)
                scanned += 1
            except OSError:
                pass

    by_hash: dict[str, list[str]] = {}
    for sz, paths in by_size.items():
        if len(paths) < 2:
            continue
        for p in paths:
            try:
                digest = calculate_file_hashes(p, ("sha256",))["sha256"]
                by_hash.setdefault(digest, []).append(str(p))
            except OSError:
                pass
    return [
        {"sha256": h, "count": len(paths), "paths": paths}
        for h, paths in by_hash.items()
        if len(paths) > 1
    ]
