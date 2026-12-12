"""Map stored analysis results to the modules and tables in a combined report."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

from app.database.db_manager import DatabaseManager


MODULE_TITLES = {
    "system_triage": "System, Apps & Drivers",
    "logs": "Log Analysis",
    "user_activity": "User Activity",
    "browser": "Browser Activity",
    "usb_devices": "USB & External Devices",
    "memory": "Memory Analysis",
    "network": "Network Analysis",
    "metadata": "File & Metadata",
    "steganography": "Steganography",
    "malware": "Malware Investigation",
}

TRIAGE_SCANS = {
    "system_overview": ("system_triage", "System, apps, drivers and Trash", None),
    "media": ("metadata", "User media and documents", "media_files"),
    "user_activity": ("user_activity", "User accounts and activity", None),
    "persistence": ("system_triage", "Startup and persistence", None),
    "logs": ("logs", "System logs", None),
    "usb": ("usb_devices", "USB devices and connection history", "devices"),
    "network": ("network", "Live network and configuration", None),
    "malware_staging": ("malware", "Suspicious staging files and processes", "staging_indicators"),
    "browser": ("browser", "Discovered browser profiles", None),
}


def report_module(module: str) -> str:
    if module in TRIAGE_SCANS:
        return TRIAGE_SCANS[module][0]
    return "system_triage" if module == "configuration_persistence" else module


def record_triage_results(
    db: DatabaseManager, case_id: str, results: dict[str, Any], source: str,
    *, scan_warnings: dict[str, list[str]] | None = None,
) -> None:
    for key, (module, title, collection) in TRIAGE_SCANS.items():
        if key in results:
            raw = results[key]
            warnings = list((scan_warnings or {}).get(key, ()))
            if isinstance(raw, dict) and isinstance(raw.get("warnings"), list):
                warnings.extend(str(warning) for warning in raw["warnings"])
            db.record_analysis_result(
                case_id, module, f"{source} - {title}", {collection: raw} if collection else raw,
                warnings=warnings, status="Partial" if warnings else "Completed",
            )


def analysis_results(db: DatabaseManager, case_id: str, modules: set[str] | None) -> list[dict[str, Any]]:
    results = []
    for row in db.list_analysis_results(case_id):
        module = report_module(row["module"])
        if modules is not None and module not in modules:
            continue
        warnings = []
        try:
            details = json.loads(row["raw_json"])
            warnings = json.loads(row["warnings"])
        except (TypeError, ValueError):
            details = {}
            warnings = ["Stored details or warnings could not be read."]
        results.append({
            "module": module,
            "summary": row["summary"],
            "created_at": row["created_at"],
            "status": row["status"],
            "evidence_id": row["evidence_id"],
            "tool_version": row["tool_version"],
            "warnings": warnings,
            "details": details,
        })
    return results


def field_label(key: str) -> str:
    labels = {"sha256": "SHA-256", "sha1": "SHA-1", "sha512": "SHA-512", "md5": "MD5"}
    return labels.get(key, key.replace("_", " ").capitalize())


def field_text(value: Any) -> str:
    if isinstance(value, dict):
        return " | ".join(f"{field_label(key)}: {field_text(item)}" for key, item in value.items())
    if isinstance(value, list):
        return ", ".join(field_text(item) for item in value)
    return "" if value is None else str(value)


def scan_tables(details: Any) -> list[tuple[str, list[tuple[str, str]]]]:
    """Separate collections from scan properties while preserving every collected record."""
    if isinstance(details, list):
        details = {"records": details}
    elif not isinstance(details, dict):
        details = {"result": details}
    properties = []
    collections = []
    for key, value in details.items():
        label = field_label(key)
        if isinstance(value, list):
            collections.append((label, [(str(index), field_text(item)) for index, item in enumerate(value, 1)]))
        else:
            properties.append((label, field_text(value)))
    return ([("Scan properties", properties)] if properties else []) + collections


def numbered_scans(scans: list[dict[str, Any]]) -> Iterator[
    tuple[int, dict[str, Any], list[tuple[str, list[tuple[str, str]], int | None]]]
]:
    """Keep every scan in the report and print identical tables once per module."""
    first_table: dict[tuple[str, tuple[tuple[str, str], ...]], int] = {}
    for number, scan in enumerate(scans, 1):
        sections = []
        for title, rows in scan_tables(scan["details"]):
            first = first_table.setdefault((title, tuple(rows)), number) if rows else number
            sections.append((title, rows, first if first != number else None))
        yield number, scan, sections
