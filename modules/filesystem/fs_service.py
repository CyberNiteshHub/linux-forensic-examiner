"""Module 01: Linux File System Forensics — Service & Parsers."""

from __future__ import annotations

import json
import os
import shutil
import stat
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.logging_config import get_logger
from app.security.forensic_security import calculate_file_hashes, run_safe_subprocess, sanitize_filename

logger = get_logger("filesystem")

MBR_TYPES = {
    0x00: "Empty",
    0x07: "NTFS / exFAT",
    0x0B: "FAT32 (CHS)",
    0x0C: "FAT32 (LBA)",
    0x82: "Linux Swap",
    0x83: "Linux Native (EXT2/3/4/XFS/Btrfs)",
    0x8E: "Linux LVM",
    0xEE: "GPT Protective MBR",
    0xEF: "EFI System Partition",
    0xFD: "Linux RAID",
}


def detect_filesystem_signature(fh, base_offset: int = 0) -> str:
    """Identify filesystem type from superblock/boot-sector magic bytes."""
    try:
        fh.seek(base_offset)
        boot = fh.read(512)
        if len(boot) >= 11 and boot[3:11] == b"NTFS    ":
            return "NTFS"
        if len(boot) >= 11 and boot[3:11] == b"EXFAT   ":
            return "exFAT"
        if len(boot) >= 90 and boot[82:90] == b"FAT32   ":
            return "FAT32"
        if len(boot) >= 4 and boot[0:4] == b"XFSB":
            return "XFS"

        # EXT2/3/4 superblock at offset 1024, magic 0xEF53 at +56 (1080)
        fh.seek(base_offset + 1024)
        sb = fh.read(256)
        if len(sb) >= 100 and struct.unpack_from("<H", sb, 56)[0] == 0xEF53:
            incompat = struct.unpack_from("<I", sb, 96)[0]
            compat = struct.unpack_from("<I", sb, 92)[0]
            if incompat & 0x0040:  # EXT4 extents
                return "EXT4"
            if compat & 0x0004:  # has_journal
                return "EXT3"
            return "EXT2"

        # Btrfs magic at offset 0x10040
        fh.seek(base_offset + 0x10040)
        if fh.read(8) == b"_BHRfS_M":
            return "Btrfs"
    except OSError:
        pass
    return "Unknown"


def parse_disk_image_partitions(image_path: Path) -> dict[str, Any]:
    """Inspect a RAW/DD/IMG disk image for MBR/GPT partition tables and filesystem signatures."""
    result: dict[str, Any] = {
        "image_path": str(image_path),
        "size_bytes": image_path.stat().st_size,
        "format": image_path.suffix.lstrip(".").upper() or "RAW",
        "partition_scheme": "None / Superfloppy",
        "partitions": [],
        "warnings": [],
    }

    # Check E01 via ewfinfo / mmls if E01
    if image_path.suffix.lower() in (".e01", ".ex01"):
        if shutil.which("ewfinfo"):
            proc = run_safe_subprocess(["ewfinfo", str(image_path)], timeout=20)
            result["ewfinfo"] = proc.stdout
        else:
            result["warnings"].append("E01 image detected, but 'ewfinfo' (ewf-tools) is not installed. Run: sudo apt install ewf-tools sleuthkit")
            return result

        if shutil.which("mmls"):
            proc = run_safe_subprocess(["mmls", str(image_path)], timeout=20)
            if proc.returncode == 0 and proc.stdout.strip():
                result["mmls_output"] = proc.stdout
                for line in proc.stdout.splitlines():
                    s = line.strip()
                    if s.startswith("GUID Partition Table"):
                        result["partition_scheme"] = "GPT"
                    elif s.startswith("DOS Partition Table"):
                        result["partition_scheme"] = "MBR"
                    elif ":" in s and s[0].isdigit():
                        parts = s.split(None, 5)
                        if len(parts) >= 6 and parts[2].isdigit() and parts[3].isdigit():
                            start_lba = int(parts[2])
                            end_lba = int(parts[3])
                            length_sec = int(parts[4]) if parts[4].isdigit() else (end_lba - start_lba + 1)
                            result["partitions"].append({
                                "index": parts[0].rstrip(":"),
                                "scheme": result["partition_scheme"],
                                "type": parts[5],
                                "start_lba": start_lba,
                                "end_lba": end_lba,
                                "size_bytes": length_sec * 512,
                                "filesystem": "Sleuth Kit (use fls/fsstat)",
                            })
        else:
            result["warnings"].append("Sleuth Kit 'mmls' is not installed. Run: sudo apt install sleuthkit")
        return result

    # Try Sleuth Kit mmls first if available
    if shutil.which("mmls"):
        proc = run_safe_subprocess(["mmls", str(image_path)], timeout=20)
        if proc.returncode == 0 and proc.stdout.strip():
            result["mmls_output"] = proc.stdout

    with open(image_path, "rb") as fh:
        mbr = fh.read(512)
        if len(mbr) < 512:
            result["warnings"].append("File smaller than 512 bytes.")
            return result

        sig = struct.unpack_from("<H", mbr, 510)[0]
        if sig == 0xAA55:
            # Check for GPT at LBA 1
            fh.seek(512)
            gpt_hdr = fh.read(92)
            if len(gpt_hdr) >= 92 and gpt_hdr[0:8] == b"EFI PART":
                result["partition_scheme"] = "GPT"
                part_entry_lba = struct.unpack_from("<Q", gpt_hdr, 72)[0]
                num_entries = min(struct.unpack_from("<I", gpt_hdr, 80)[0], 128)
                entry_size = struct.unpack_from("<I", gpt_hdr, 84)[0]
                fh.seek(part_entry_lba * 512)
                for idx in range(num_entries):
                    entry = fh.read(entry_size)
                    if len(entry) < 128:
                        break
                    type_guid = entry[0:16]
                    if type_guid == b"\x00" * 16:
                        continue
                    first_lba, last_lba = struct.unpack_from("<QQ", entry, 32)
                    name = entry[56:128].decode("utf-16-le", errors="ignore").rstrip("\x00")
                    fs_type = detect_filesystem_signature(fh, first_lba * 512)
                    result["partitions"].append({
                        "index": idx + 1,
                        "scheme": "GPT",
                        "type": name or "GPT Partition",
                        "start_lba": first_lba,
                        "end_lba": last_lba,
                        "size_bytes": (last_lba - first_lba + 1) * 512,
                        "filesystem": fs_type,
                    })
            else:
                result["partition_scheme"] = "MBR"
                for idx in range(4):
                    offset = 446 + idx * 16
                    part_type = mbr[offset + 4]
                    if part_type == 0:
                        continue
                    start_lba, num_sectors = struct.unpack_from("<II", mbr, offset + 8)
                    fs_type = detect_filesystem_signature(fh, start_lba * 512)
                    result["partitions"].append({
                        "index": idx + 1,
                        "scheme": "MBR",
                        "type": MBR_TYPES.get(part_type, f"0x{part_type:02X}"),
                        "start_lba": start_lba,
                        "end_lba": start_lba + num_sectors - 1,
                        "size_bytes": num_sectors * 512,
                        "filesystem": fs_type,
                    })

        if not result["partitions"]:
            fs_type = detect_filesystem_signature(fh, 0)
            if fs_type != "Unknown":
                result["partitions"].append({
                    "index": 1,
                    "scheme": "Direct Filesystem",
                    "type": fs_type,
                    "start_lba": 0,
                    "end_lba": result["size_bytes"] // 512,
                    "size_bytes": result["size_bytes"],
                    "filesystem": fs_type,
                })
    return result


def enumerate_directory_tree(
    root_dir: Path,
    max_files: int = 5000,
    compute_hashes: bool = False,
    progress_cb=None,
    is_cancelled=None,
) -> dict[str, Any]:
    """Enumerate files, permissions, SUID/SGID, symlinks, hidden entries, and timestamps in a mounted/extracted tree."""
    entries: list[dict[str, Any]] = []
    suid_sgid: list[dict[str, Any]] = []
    hidden_entries: list[dict[str, Any]] = []
    symlinks: list[dict[str, Any]] = []
    warnings: list[str] = []

    count = 0
    for current_root, dirs, files in os.walk(root_dir, followlinks=False):
        if is_cancelled and is_cancelled():
            break
        rel_dir = Path(current_root).relative_to(root_dir)
        for dname in dirs:
            if dname.startswith("."):
                hidden_entries.append({"path": str(rel_dir / dname), "kind": "Directory"})

        for fname in files:
            if count >= max_files:
                warnings.append(f"Reached max_files limit ({max_files}); remaining files omitted.")
                break
            fpath = Path(current_root) / fname
            rel_path = str(rel_dir / fname)
            try:
                st = fpath.lstat()
                mode = st.st_mode
                is_link = stat.S_ISLNK(mode)
                is_suid = bool(mode & stat.S_ISUID)
                is_sgid = bool(mode & stat.S_ISGID)
                is_hidden = fname.startswith(".") or any(p.startswith(".") for p in Path(rel_path).parts)
                sha256 = ""
                if compute_hashes and stat.S_ISREG(mode) and st.st_size <= 50 * 1024 * 1024:
                    sha256 = calculate_file_hashes(fpath, ("sha256",))["sha256"]

                rec = {
                    "name": fname,
                    "rel_path": rel_path,
                    "full_path": str(fpath),
                    "inode": st.st_ino,
                    "size": st.st_size,
                    "mode_octal": oct(stat.S_IMODE(mode)),
                    "perms": stat.filemode(mode),
                    "uid": st.st_uid,
                    "gid": st.st_gid,
                    "nlink": st.st_nlink,
                    "mtime_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                    "ctime_utc": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat(),
                    "atime_utc": datetime.fromtimestamp(st.st_atime, tz=timezone.utc).isoformat(),
                    "is_symlink": is_link,
                    "is_suid": is_suid,
                    "is_sgid": is_sgid,
                    "is_hidden": is_hidden,
                    "sha256": sha256,
                }
                entries.append(rec)
                if is_suid or is_sgid:
                    suid_sgid.append(rec)
                if is_hidden:
                    hidden_entries.append({"path": rel_path, "kind": "File"})
                if is_link:
                    try:
                        target = os.readlink(fpath)
                    except OSError:
                        target = "<unreadable>"
                    symlinks.append({"path": rel_path, "target": target})
                count += 1
                if progress_cb and count % 100 == 0:
                    progress_cb(min(95, int((count / max_files) * 90)), f"Scanned {count} files...")
            except OSError as exc:
                warnings.append(f"Error reading {fpath}: {exc}")
        if count >= max_files:
            break

    return {
        "root": str(root_dir),
        "total_files": len(entries),
        "entries": entries,
        "suid_sgid": suid_sgid,
        "hidden_entries": hidden_entries,
        "symlinks": symlinks,
        "warnings": warnings,
    }


def detect_linux_block_devices() -> list[dict[str, str]]:
    """Detect local block devices on Linux via lsblk (read-only query)."""
    if not shutil.which("lsblk"):
        return []
    try:
        proc = run_safe_subprocess(
            ["lsblk", "-J", "-o", "NAME,SIZE,TYPE,FSTYPE,UUID,MOUNTPOINT,MODEL"],
            timeout=10,
        )
        if proc.returncode == 0:
            data = json.loads(proc.stdout)
            return data.get("blockdevices", [])
    except Exception as exc:
        logger.warning("lsblk detection failed: %s", exc)
    return []


def export_selected_file(source_file: Path, dest_dir: Path) -> Path:
    """Safely export a read-only copy of an examined file to the isolated extracted directory."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_filename(source_file.name, "exported_file")
    dest = dest_dir / safe_name
    counter = 1
    while dest.exists():
        dest = dest_dir / f"{dest.stem}_{counter}{dest.suffix}"
        counter += 1
    shutil.copy2(source_file, dest)
    return dest


def parse_ext4_superblock(image_path: Path, base_offset: int = 0) -> dict[str, Any]:
    """Parse EXT2/3/4 superblock & journal metadata directly from a disk image."""
    with open(image_path, "rb") as fh:
        fh.seek(base_offset + 1024)
        sb = fh.read(1024)
    if len(sb) < 256 or struct.unpack_from("<H", sb, 56)[0] != 0xEF53:
        return {"error": "No valid EXT2/3/4 superblock magic (0xEF53) found at offset."}

    inodes_count, blocks_count = struct.unpack_from("<II", sb, 0)
    free_blocks, free_inodes = struct.unpack_from("<II", sb, 12)
    log_block_size = struct.unpack_from("<I", sb, 24)[0]
    block_size = 1024 << min(log_block_size, 6)
    mtime_epoch, wtime_epoch = struct.unpack_from("<II", sb, 44)
    mnt_count, max_mnt_count = struct.unpack_from("<HH", sb, 52)
    feat_compat, feat_incompat, feat_ro_compat = struct.unpack_from("<III", sb, 92)
    uuid_bytes = sb[104:120]
    uuid_str = (
        f"{uuid_bytes[0:4].hex()}-{uuid_bytes[4:6].hex()}-{uuid_bytes[6:8].hex()}-"
        f"{uuid_bytes[8:10].hex()}-{uuid_bytes[10:16].hex()}"
    )
    vol_name = sb[120:136].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    last_mounted = sb[136:200].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    journal_inum = struct.unpack_from("<I", sb, 224)[0] if len(sb) >= 228 else 0

    def _ep(val: int) -> str:
        return datetime.fromtimestamp(val, tz=timezone.utc).isoformat() if val > 0 else "Never / Not Recorded"

    return {
        "volume_name": vol_name or "(unnamed)",
        "uuid": uuid_str,
        "block_size": block_size,
        "blocks_count": blocks_count,
        "free_blocks": free_blocks,
        "inodes_count": inodes_count,
        "free_inodes": free_inodes,
        "mount_count": mnt_count,
        "last_mount_utc": _ep(mtime_epoch),
        "last_write_utc": _ep(wtime_epoch),
        "last_mounted_path": last_mounted or "(not recorded)",
        "has_journal": bool(feat_compat & 0x0004),
        "journal_inode": journal_inum,
        "ext4_extents": bool(feat_incompat & 0x0040),
        "64bit_support": bool(feat_incompat & 0x0080),
    }


def sleuthkit_deleted_and_fsstat(image_path: Path, offset_sectors: int = 0) -> dict[str, Any]:
    """Use Sleuth Kit (fls / fsstat) if installed to enumerate deleted file metadata & journal info."""
    out: dict[str, Any] = {"deleted_entries": [], "fsstat": "", "warnings": []}
    if shutil.which("fls"):
        try:
            args = ["fls", "-r", "-d", "-p"]
            if offset_sectors > 0:
                args.extend(["-o", str(offset_sectors)])
            args.append(str(image_path))
            proc = run_safe_subprocess(args, timeout=45)
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    out["deleted_entries"].append(line.strip())
            else:
                out["warnings"].append((proc.stderr or "fls returned non-zero").strip())
        except Exception as exc:
            out["warnings"].append(f"fls error: {exc}")
    else:
        out["warnings"].append("Sleuth Kit 'fls' not installed on PATH; deleted-inode enumeration unavailable.")

    if shutil.which("fsstat"):
        try:
            args = ["fsstat"]
            if offset_sectors > 0:
                args.extend(["-o", str(offset_sectors)])
            args.append(str(image_path))
            proc = run_safe_subprocess(args, timeout=30)
            out["fsstat"] = (proc.stdout or proc.stderr or "")[:4000]
        except Exception as exc:
            out["warnings"].append(f"fsstat error: {exc}")
    return out


def sleuthkit_recover_inode(image_path: Path, offset_sectors: int, inode: str, dest_dir: Path, filename: str) -> Path:
    """Recover file content for a deleted inode using Sleuth Kit icat into isolated dest_dir."""
    if not shutil.which("icat"):
        raise FileNotFoundError("Sleuth Kit 'icat' is not installed on PATH.")
    dest_dir.mkdir(parents=True, exist_ok=True)
    out_file = dest_dir / sanitize_filename(filename, f"inode_{inode}.bin")
    args = ["icat"]
    if offset_sectors > 0:
        args.extend(["-o", str(offset_sectors)])
    args.extend([str(image_path), inode])
    import subprocess
    proc = subprocess.run(args, shell=False, capture_output=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", errors="replace"))
    out_file.write_bytes(proc.stdout)
    return out_file


def carve_signatures_from_image(image_path: Path, dest_dir: Path, max_scan_bytes: int = 32 * 1024 * 1024, max_carve: int = 40) -> list[dict[str, Any]]:
    """Signature-based file carving (JPEG, PNG, PDF) from a raw image into an isolated directory."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    carved: list[dict[str, Any]] = []
    with open(image_path, "rb") as fh:
        blob = fh.read(max_scan_bytes)

    specs = [
        ("JPEG", b"\xff\xd8\xff", b"\xff\xd9", ".jpg", 5 * 1024 * 1024),
        ("PNG", b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82", ".png", 5 * 1024 * 1024),
        ("PDF", b"%PDF-", b"%%EOF", ".pdf", 5 * 1024 * 1024),
    ]
    for kind, header, footer, ext, max_sz in specs:
        start = 0
        while len(carved) < max_carve:
            idx = blob.find(header, start)
            if idx == -1:
                break
            end = blob.find(footer, idx + len(header))
            if end != -1 and (end + len(footer) - idx) <= max_sz:
                payload = blob[idx : end + len(footer)]
                out = dest_dir / f"carved_{kind.lower()}_{idx:#x}{ext}"
                out.write_bytes(payload)
                sha = calculate_file_hashes(out, ("sha256",))["sha256"]
                carved.append({
                    "type": kind,
                    "offset": hex(idx),
                    "size_bytes": len(payload),
                    "output_path": str(out),
                    "sha256": sha,
                })
                start = end + len(footer)
            else:
                start = idx + len(header)
    return carved
