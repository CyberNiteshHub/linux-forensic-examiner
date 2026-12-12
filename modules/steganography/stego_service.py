"""Module 09: Steganography Forensics — Service (Native Python + Steghide/zsteg/Binwalk)."""

from __future__ import annotations

import shutil
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Any

from app.security.forensic_security import calculate_file_hashes, run_safe_subprocess, sanitize_filename
from modules.metadata.metadata_service import detect_magic, shannon_entropy

_EMBEDDED_SIGS: list[tuple[bytes, str]] = [
    (b"PK\x03\x04", "ZIP / OpenXML Archive"),
    (b"%PDF-", "PDF Document"),
    (b"\x7fELF", "ELF Binary"),
    (b"\x1f\x8b\x08", "GZIP Stream"),
    (b"Rar!\x1a\x07", "RAR Archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive"),
]


def analyze_steganography(
    file_path: Path,
    extract_dir: Path | None = None,
    passphrase: str = "",
    run_extract: bool = False,
) -> dict[str, Any]:
    """Perform structural, appended-data, chunk/comment, LSB, entropy, and external tool steganography analysis."""
    if run_extract and extract_dir is not None:
        extract_dir.mkdir(parents=True, exist_ok=True)
        extract_dir = Path(tempfile.mkdtemp(prefix="analysis-", dir=extract_dir))
    data = file_path.read_bytes()
    file_hashes = calculate_file_hashes(file_path, ("md5", "sha256"))
    magic, ext_mismatch = detect_magic(data[:32], file_path.suffix)
    entropy = shannon_entropy(data[: 1024 * 1024])
    findings: list[dict[str, str]] = []
    extracted_files: list[dict[str, Any]] = []
    warnings: list[str] = []

    findings.append({
        "check": "Target Summary",
        "severity": "Info",
        "detail": f"Type={magic} | Size={len(data):,} B | Entropy={entropy}/8.0 | SHA-256={file_hashes['sha256']}",
    })

    if ext_mismatch:
        findings.append({
            "check": "Signature Mismatch",
            "severity": "Medium",
            "detail": f"Detected {magic} signature with extension '{file_path.suffix}'",
        })

    def _save_extracted(payload: bytes, suffix_name: str, origin: str) -> None:
        if not run_extract or extract_dir is None:
            return
        extract_dir.mkdir(parents=True, exist_ok=True)
        out = extract_dir / f"{sanitize_filename(file_path.stem)}_{suffix_name}"
        out.write_bytes(payload)
        h = calculate_file_hashes(out, ("sha256",))["sha256"]
        p_magic, _ = detect_magic(payload[:32], "")
        extracted_files.append({
            "name": out.name,
            "origin": origin,
            "magic_type": p_magic,
            "size_bytes": len(payload),
            "sha256": h,
            "path": str(out),
        })
        findings.append({
            "check": f"Extracted ({origin})",
            "severity": "Info",
            "detail": f"Saved safely (not executed) to {out} | Type={p_magic} | {len(payload):,} B | SHA-256={h}",
        })

    # JPEG EOI (0xFFD9) appended data + COM (0xFFFE) comment marker check
    if data.startswith(b"\xff\xd8\xff"):
        # Scan for COM markers (0xFF 0xFE)
        pos = 2
        while pos + 4 <= len(data) and data[pos] == 0xFF:
            marker = data[pos + 1]
            if marker in (0xD9, 0xDA):  # EOI or SOS
                break
            if marker == 0x00 or (0xD0 <= marker <= 0xD8):
                pos += 2
                continue
            seg_len = struct.unpack_from(">H", data, pos + 2)[0]
            if marker == 0xFE and seg_len >= 2 and pos + 2 + seg_len <= len(data):
                com_txt = data[pos + 4 : pos + 2 + seg_len].decode("utf-8", errors="replace").strip()
                if com_txt:
                    findings.append({
                        "check": "JPEG Comment (COM)",
                        "severity": "Medium",
                        "detail": f"Embedded JPEG comment: {com_txt[:220]}",
                    })
            pos += 2 + seg_len

        eoi_idx = data.rfind(b"\xff\xd9")
        if eoi_idx != -1 and eoi_idx + 2 < len(data):
            trailing_bytes = data[eoi_idx + 2 :]
            t_magic, _ = detect_magic(trailing_bytes[:32], "")
            findings.append({
                "check": "JPEG Trailing Data",
                "severity": "High",
                "detail": f"{len(trailing_bytes):,} bytes found after JPEG EOI (0xFFD9) — detected type: {t_magic}",
            })
            _save_extracted(trailing_bytes, "jpeg_trailing.bin", "JPEG Post-EOI")

    # PNG chunk structure, tEXt/zTXt chunks & IEND trailing data check
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        chunks = []
        while pos + 8 <= len(data):
            length = struct.unpack_from(">I", data, pos)[0]
            ctype = data[pos + 4 : pos + 8].decode("ascii", errors="replace")
            chunk_data = data[pos + 8 : pos + 8 + length]
            chunks.append(f"{ctype}({length}B)")
            if ctype == "tEXt" and b"\x00" in chunk_data:
                k, v = chunk_data.split(b"\x00", 1)
                findings.append({
                    "check": "PNG tEXt Metadata",
                    "severity": "Medium",
                    "detail": f"{k.decode('latin-1', errors='replace')}: {v.decode('utf-8', errors='replace')[:220]}",
                })
            elif ctype == "zTXt" and b"\x00\x00" in chunk_data:
                k, comp = chunk_data.split(b"\x00\x00", 1)
                try:
                    val = zlib.decompress(comp).decode("utf-8", errors="replace")
                except Exception:
                    val = "<compressed>"
                findings.append({
                    "check": "PNG zTXt Metadata",
                    "severity": "Medium",
                    "detail": f"{k.decode('latin-1', errors='replace')}: {val[:220]}",
                })
            pos += 12 + length
            if ctype == "IEND":
                if pos < len(data):
                    trailing_bytes = data[pos:]
                    t_magic, _ = detect_magic(trailing_bytes[:32], "")
                    findings.append({
                        "check": "PNG Trailing Data",
                        "severity": "High",
                        "detail": f"{len(trailing_bytes):,} bytes found after PNG IEND — detected type: {t_magic}",
                    })
                    _save_extracted(trailing_bytes, "png_trailing.bin", "PNG Post-IEND")
                break
        findings.append({
            "check": "PNG Chunks",
            "severity": "Info",
            "detail": ", ".join(chunks[:20]),
        })

    # BMP declared file size vs actual size check
    if data.startswith(b"BM") and len(data) >= 14:
        declared_sz = struct.unpack_from("<I", data, 2)[0]
        if 14 <= declared_sz < len(data):
            trailing_bytes = data[declared_sz:]
            t_magic, _ = detect_magic(trailing_bytes[:32], "")
            findings.append({
                "check": "BMP Trailing Data",
                "severity": "High",
                "detail": f"BMP header declares {declared_sz:,} B, actual {len(data):,} B ({len(trailing_bytes):,} trailing B, type: {t_magic})",
            })
            _save_extracted(trailing_bytes, "bmp_trailing.bin", "BMP Post-EOF")

    # WAV RIFF declared size & 16-bit PCM LSB check
    if data.startswith(b"RIFF") and len(data) >= 44 and data[8:12] == b"WAVE":
        riff_sz = struct.unpack_from("<I", data, 4)[0] + 8
        if 44 <= riff_sz < len(data):
            trailing_bytes = data[riff_sz:]
            t_magic, _ = detect_magic(trailing_bytes[:32], "")
            findings.append({
                "check": "WAV Trailing Data",
                "severity": "High",
                "detail": f"RIFF declares {riff_sz:,} B, actual {len(data):,} B ({len(trailing_bytes):,} trailing B, type: {t_magic})",
            })
            _save_extracted(trailing_bytes, "wav_trailing.bin", "WAV Post-RIFF")
        data_idx = data.find(b"data", 12)
        if data_idx != -1 and data_idx + 8 < len(data):
            pcm = data[data_idx + 8 : data_idx + 8 + 8000]
            wav_bits = [pcm[i] & 1 for i in range(0, len(pcm) - 1, 2)]
            wav_chars = []
            for i in range(0, len(wav_bits) - 8, 8):
                b_val = 0
                for bit in wav_bits[i : i + 8]:
                    b_val = (b_val << 1) | bit
                wav_chars.append(chr(b_val) if 32 <= b_val <= 126 else ".")
            findings.append({
                "check": "WAV PCM LSB Preview",
                "severity": "Info",
                "detail": f"First 160 WAV-LSB chars: {''.join(wav_chars)[:160]}",
            })

    # Embedded magic signature scan inside file body (pure Python fallback alongside binwalk)
    for sig, sig_label in _EMBEDDED_SIGS:
        off = data.find(sig, 16)
        if off != -1:
            # Skip expected PK signature if target itself is a ZIP/Office container
            if sig == b"PK\x03\x04" and data.startswith(b"PK\x03\x04"):
                continue
            findings.append({
                "check": "Embedded Signature",
                "severity": "High",
                "detail": f"Found {sig_label} signature at byte offset 0x{off:X} ({off:,})",
            })

    # Native Python LSB preview & optional full-stream extraction on PNG/BMP via Pillow
    lsb_preview = ""
    if magic in ("PNG Image", "BMP Image"):
        try:
            from PIL import Image  # type: ignore

            with Image.open(file_path) as img:
                has_alpha = "A" in img.getbands()
                rgb = img.convert("RGB")
                raw_pixels = rgb.get_flattened_data() if hasattr(rgb, "get_flattened_data") else rgb.getdata()
                pixel_limit = 200000 if run_extract else 4000
                pixels = list(raw_pixels)[:pixel_limit]
                bits = []
                for r, g, b in pixels:
                    bits.extend((r & 1, g & 1, b & 1))
                decoded_bytes = bytearray()
                chars = []
                stop_preview = False
                for i in range(0, len(bits) - 8, 8):
                    byte = 0
                    for bit in bits[i : i + 8]:
                        byte = (byte << 1) | bit
                    decoded_bytes.append(byte)
                    if not stop_preview and len(chars) < 160:
                        if 32 <= byte <= 126:
                            chars.append(chr(byte))
                        elif byte == 0 and len(chars) >= 6:
                            stop_preview = True
                        else:
                            chars.append(".")
                lsb_preview = "".join(chars)[:160]
                findings.append({
                    "check": "LSB Bitstream Preview",
                    "severity": "Info",
                    "detail": f"First 160 LSB-decoded chars: {lsb_preview}",
                })
                if run_extract and extract_dir and decoded_bytes:
                    _save_extracted(bytes(decoded_bytes[:65536]), "lsb_stream.bin", "RGB LSB Stream")
                if has_alpha:
                    alpha_px = list(img.convert("RGBA").getchannel("A").getdata())[:4000]
                    a_bits = [a & 1 for a in alpha_px]
                    a_chars = []
                    for i in range(0, len(a_bits) - 8, 8):
                        b_val = 0
                        for bit in a_bits[i : i + 8]:
                            b_val = (b_val << 1) | bit
                        a_chars.append(chr(b_val) if 32 <= b_val <= 126 else ".")
                    findings.append({
                        "check": "Alpha Channel LSB Preview",
                        "severity": "Info",
                        "detail": f"First 120 Alpha-LSB chars: {''.join(a_chars)[:120]}",
                    })
        except Exception as exc:
            warnings.append(f"LSB preview error: {exc}")

    # External tools (Binwalk, Steghide, zsteg)
    external_outputs: dict[str, str] = {}
    for tool, args in (
        ("binwalk", [str(file_path)]),
        ("steghide", ["info", "-p", passphrase, str(file_path)]),
        ("zsteg", [str(file_path)]),
    ):
        if shutil.which(tool):
            try:
                proc = run_safe_subprocess([tool, *args], timeout=20)
                external_outputs[tool] = (proc.stdout or proc.stderr or "").strip()[:1500]
            except Exception as exc:
                external_outputs[tool] = f"Error: {exc}"
        else:
            external_outputs[tool] = f"Unavailable ('{tool}' not installed on PATH)"

    # Optional isolated extraction via Steghide / Binwalk
    if run_extract and extract_dir is not None:
        extract_dir.mkdir(parents=True, exist_ok=True)
        if shutil.which("steghide"):
            st_out = extract_dir / f"{sanitize_filename(file_path.stem)}_steghide_extracted.bin"
            try:
                proc = run_safe_subprocess(
                    ["steghide", "extract", "-sf", str(file_path), "-xf", str(st_out), "-p", passphrase, "-f"],
                    timeout=20,
                )
                external_outputs["steghide_extract"] = (proc.stdout or proc.stderr or "").strip()[:1000]
                if st_out.is_file() and st_out.stat().st_size > 0:
                    eh = calculate_file_hashes(st_out, ("sha256",))["sha256"]
                    em, _ = detect_magic(st_out.read_bytes()[:32], "")
                    extracted_files.append({
                        "name": st_out.name,
                        "origin": "Steghide Extract",
                        "magic_type": em,
                        "size_bytes": st_out.stat().st_size,
                        "sha256": eh,
                        "path": str(st_out),
                    })
                    findings.append({
                        "check": "Steghide Extracted",
                        "severity": "High",
                        "detail": f"Extracted payload saved safely to {st_out} ({em}, SHA-256: {eh})",
                    })
            except Exception as exc:
                external_outputs["steghide_extract"] = f"Error: {exc}"

        if shutil.which("binwalk"):
            bw_dir = extract_dir / f"{sanitize_filename(file_path.stem)}_binwalk"
            bw_dir.mkdir(parents=True, exist_ok=True)
            try:
                proc = run_safe_subprocess(["binwalk", "-e", "-C", str(bw_dir), str(file_path)], timeout=30)
                external_outputs["binwalk_extract"] = (proc.stdout or proc.stderr or "").strip()[:1000]
                for bf in bw_dir.rglob("*"):
                    if bf.is_file():
                        eh = calculate_file_hashes(bf, ("sha256",))["sha256"]
                        em, _ = detect_magic(bf.read_bytes()[:32], bf.suffix)
                        extracted_files.append({
                            "name": bf.name,
                            "origin": "Binwalk Carve",
                            "magic_type": em,
                            "size_bytes": bf.stat().st_size,
                            "sha256": eh,
                            "path": str(bf),
                        })
            except Exception as exc:
                external_outputs["binwalk_extract"] = f"Error: {exc}"

    return {
        "file": str(file_path),
        "magic_type": magic,
        "entropy": entropy,
        "hashes": file_hashes,
        "findings": findings,
        "extracted_files": extracted_files,
        "external_outputs": external_outputs,
        "warnings": warnings,
    }
