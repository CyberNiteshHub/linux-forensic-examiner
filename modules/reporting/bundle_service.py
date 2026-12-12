"""Portable Forensic Bundle (.zip) Export & Import Service."""

from __future__ import annotations

import hashlib
import json
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from app.core.app_context import AppContext
from app.models.forensic_models import FindingModel, TimelineEventModel, utc_now_iso
from app.security.forensic_security import calculate_file_hashes
from modules.reporting.report_data import record_triage_results, report_module
from modules.reporting.report_service import collect_report_data, generate_html_report, generate_pdf_report


class BundleMergeRequired(ValueError):
    """The destination already contains investigation data."""


_TRIAGE_TABLES = {
    "system_overview": {
        "apps": "manager name version arch",
        "processes": "pid ppid uid name cmdline",
        "drivers": "module size_bytes ref_count used_by state",
        "network_state": "kind name state mac details",
        "trash": "user name original_path deletion_date size_bytes sha256 trash_path",
    },
    "browser": {
        "history": "browser visit_time_utc title url visit_count suspicious",
        "downloads": "browser start_utc target_path url bytes state",
        "cookies": "browser host name path secure httponly expires_utc",
        "bookmarks": "browser title url added_utc",
        "extensions": "browser id name version permissions",
        "search_queries": "browser timestamp_utc engine query url",
        "top_domains": "domain visits",
    },
    "user_activity": {
        "users": "username uid gid groups home shell gecos",
        "auth_events": "event_type user source_ip raw_ts detail source",
        "utmp_records": "source_type record_type user tty host pid timestamp_utc",
        "lastlog_records": "uid tty host timestamp_utc",
        "recent_files": "user href added modified visited",
        "shell_history": "user shell line timestamp_utc command note",
    },
    "logs": {"events": ""},
}


def _validate_rows(rows: Any, fields: str, label: str) -> None:
    required = set(fields.split())
    if not isinstance(rows, list) or any(not isinstance(row, dict) or not required.issubset(row) for row in rows):
        raise ValueError(f"Invalid rows in bundle section {label}.")


def _validate_triage_cache(cache: Any) -> None:
    if not isinstance(cache, dict):
        raise ValueError("Invalid triage data in bundle.")
    for section, tables in _TRIAGE_TABLES.items():
        group = cache.get(section, {})
        if not isinstance(group, dict):
            raise ValueError(f"Invalid bundle section {section}.")
        for table, fields in tables.items():
            _validate_rows(group.get(table, []), fields, f"{section}.{table}")
    if not isinstance(cache.get("system_overview", {}).get("system_info", {}), dict):
        raise ValueError("Invalid system information in bundle.")
    _validate_rows(cache.get("media", []), "user kind name folder size_bytes modified_utc sha256", "media")
    _validate_rows(cache.get("usb", []), "device_name vendor_id product_id serial manufacturer filesystem uuid mount_point timestamps source confidence", "usb")


def export_forensic_bundle_zip(
    ctx: AppContext,
    output_zip: Path,
    selected_modules: list[str] | None = None,
    conclusion: str = "",
) -> tuple[Path, str]:
    """Package selected triage data, SQLite findings/timeline, and PDF/HTML reports into a portable .zip."""
    case_id = ctx.current_case_id or "LFS-WORKSPACE"
    report = collect_report_data(
        ctx.db, case_id, ctx.tool_statuses, ctx.system_info, selected_modules, conclusion
    )
    findings = ctx.db.list_findings(case_id)
    timeline = ctx.db.query_timeline(case_id, limit=-1)
    selected = set(map(report_module, selected_modules)) if selected_modules is not None else None
    if selected is not None:
        findings = [f for f in findings if report_module(f["module"]) in selected]
        timeline = [t for t in timeline if report_module(t["source_module"]) in selected]
    triage_out = {
        key: val for key, val in ctx.triage_cache.items()
        if selected is None or report_module(key) in selected
    }

    manifest = {
        "bundle_version": "1.0",
        "exported_at_utc": utc_now_iso(),
        "case_id": case_id,
        "selected_modules": selected_modules,
        "triage_cache": triage_out,
        "findings": findings,
        "timeline_events": timeline,
        "analysis_results": [scan for scans in report["module_results"].values() for scan in scans],
    }

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        tmp_dir = Path(td)
        pdf_path = tmp_dir / f"{case_id}_report.pdf"
        html_path = tmp_dir / f"{case_id}_report.html"
        generate_pdf_report(report, pdf_path)
        generate_html_report(report, html_path)

        with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bundle_manifest.json", json.dumps(manifest, indent=2, default=str))
            zf.write(pdf_path, arcname=pdf_path.name)
            zf.write(html_path, arcname=html_path.name)

    zip_sha = calculate_file_hashes(output_zip, ("sha256",))["sha256"]
    ctx.db.append_audit_log("BUNDLE_EXPORTED", f"Exported portable bundle {output_zip.name} (SHA256={zip_sha[:16]}...)", case_id)
    return output_zip, zip_sha


def import_forensic_bundle_zip(ctx: AppContext, zip_path: Path, *, allow_merge: bool = False) -> dict[str, Any]:
    """Load a portable forensic .zip bundle into AppContext & SQLite so all UI tabs populate identically."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        entries = [entry for entry in zf.infolist() if entry.filename == "bundle_manifest.json"]
        if len(entries) != 1 or entries[0].file_size > 128 * 1024 * 1024:
            raise ValueError("The bundle needs one manifest of at most 128 MiB.")
        manifest = json.loads(zf.read(entries[0]).decode("utf-8"))
    if not isinstance(manifest, dict) or manifest.get("bundle_version") != "1.0":
        raise ValueError("Unsupported forensic bundle version.")
    case_id = ctx.current_case_id
    if not case_id or ctx.db.get_case(case_id) is None:
        raise ValueError("Open an active workspace before importing a bundle.")
    for key in ("analysis_results", "findings", "timeline_events"):
        records = manifest.get(key, [])
        if not isinstance(records, list) or any(not isinstance(item, dict) for item in records):
            raise ValueError(f"Invalid bundle records in {key}.")

    triage_cache = manifest.get("triage_cache", {})
    _validate_triage_cache(triage_cache)
    system = triage_cache.get("system_overview", {})
    content = {key: value for key, value in manifest.items() if key != "exported_at_utc"}
    digest = hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()
    import_key = f"bundle_import:{case_id}:{digest}"
    for rows in (system.get("trash", []), triage_cache.get("media", [])):
        for row in rows:
            row["_bundle_imported"] = True
    with ctx.db.transaction(immediate=True):
        if ctx.db.get_setting(import_key):
            return {"imported_findings": 0, "imported_timeline": 0, "modules": [], "already_imported": True}
        if not allow_merge:
            existing = ctx.db.get_dashboard_metrics(case_id)
            if existing["data_modules"] or existing["evidence_count"]:
                raise BundleMergeRequired("The current workspace already contains investigation data.")
        saved_modules = set()
        for scan in reversed(manifest.get("analysis_results", [])):
            module = report_module(scan["module"])
            ctx.db.record_analysis_result(
                case_id, module, scan["summary"], scan["details"],
                evidence_id=scan.get("evidence_id", ""), tool_version=scan.get("tool_version", ""),
                warnings=scan.get("warnings"), status=scan.get("status", "Completed"),
                recorded_at=scan.get("created_at", ""),
            )
            saved_modules.add(module)
        record_triage_results(
            ctx.db, case_id,
            {key: value for key, value in triage_cache.items() if report_module(key) not in saved_modules},
            "Imported portable bundle",
        )

        imported_findings = 0
        for f in manifest.get("findings", []):
            ctx.db.add_finding(
                FindingModel(
                    case_id=case_id,
                    module=f.get("module", "imported"),
                    category=f.get("category", "Imported"),
                    title=f.get("title", ""),
                    description=f.get("description", ""),
                    severity=f.get("severity", "Info"),
                    source_ref=f.get("source_ref", ""),
                    timestamp=f.get("timestamp", ""),
                )
            )
            imported_findings += 1

        tl_models = [
            TimelineEventModel(
                case_id=case_id,
                evidence_id=t.get("evidence_id", ""),
                timestamp_utc=t.get("timestamp_utc", ""),
                original_timestamp=t.get("original_timestamp", ""),
                timezone_info=t.get("timezone_info", "UTC"),
                source_module=t.get("source_module", "imported"),
                category=t.get("category", "Event"),
                user=t.get("user", ""),
                summary=t.get("summary", ""),
                source_ref=t.get("source_ref", ""),
                severity=t.get("severity", "Info"),
                marker=t.get("marker", ""),
                notes=t.get("notes", ""),
            )
            for t in manifest.get("timeline_events", [])
            if t.get("timestamp_utc") or t.get("original_timestamp")
        ]
        ctx.db.add_timeline_events(tl_models)
        ctx.db.append_audit_log("BUNDLE_IMPORTED", f"Imported {zip_path.name}: {imported_findings} findings, {len(tl_models)} timeline events", case_id)
        ctx.db.set_setting(import_key, "1")
    ctx.triage_cache.update(triage_cache)
    ctx.notify_data_updated("bundle_import")
    return {
        "imported_findings": imported_findings,
        "imported_timeline": len(tl_models),
        "modules": list(triage_cache),
        "already_imported": False,
    }
