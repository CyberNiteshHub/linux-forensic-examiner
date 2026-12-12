"""Module 16: Forensic Report Generator — Professional PDF, HTML, CSV, JSON."""

from __future__ import annotations

import csv
import html
import json
from collections import Counter
from pathlib import Path
from typing import Any

from app.database.db_manager import DatabaseManager
from app.models.forensic_models import ToolStatusModel, utc_now_iso
from app.security.forensic_security import calculate_file_hashes
from modules.reporting.report_branding import (
    REPORT_BRANDING_CSS,
    draw_reportlab_watermark,
    report_cover_html,
    report_watermark_html,
    reportlab_cover,
    reportlab_table_stripes,
    write_branded_qt_pdf,
)
from modules.reporting.report_data import MODULE_TITLES, analysis_results, numbered_scans, report_module


REPORT_TITLE = "Digital Forensics Investigation Report"


def collect_report_data(
    db: DatabaseManager,
    case_id: str,
    tools: list[ToolStatusModel],
    system_info: dict[str, str],
    selected_modules: list[str] | None = None,
    analyst_conclusion: str = "",
) -> dict[str, Any]:
    """Assemble deduplicated, verified case data from SQLite for forensic report generation."""
    case = db.get_case(case_id)
    if not case:
        raise ValueError(f"Case '{case_id}' not found.")
    case = dict(case)
    custom_ref = db.get_setting(f"report_case_ref:{case_id}").strip()
    if custom_ref:
        case["case_id"] = custom_ref

    evidence = db.list_evidence(case_id)
    custody = db.get_chain_of_custody(case_id)
    selected = dict.fromkeys(map(report_module, selected_modules)) if selected_modules is not None else None
    selected_set = set(selected) if selected is not None else None
    raw_findings = db.list_findings(case_id)
    if selected_set is not None:
        raw_findings = [f for f in raw_findings if report_module(f["module"]) in selected_set]

    # Deduplicate findings while preserving severity priority (High -> Medium -> Low -> Info)
    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    seen_f: dict[tuple, dict[str, Any]] = {}
    for f in raw_findings:
        key = tuple(f.get(field) for field in (
            "module", "category", "severity", "title", "description", "source_ref", "evidence_id", "timestamp"
        ))
        if key not in seen_f:
            item = dict(f)
            item["_repeat_count"] = 1
            seen_f[key] = item
        else:
            seen_f[key]["_repeat_count"] += 1
    findings = sorted(seen_f.values(), key=lambda x: (sev_rank.get(x["severity"], 9), x["module"]))

    raw_timeline = db.query_timeline(case_id, limit=-1)
    seen_t: set[tuple] = set()
    timeline: list[dict[str, Any]] = []
    for t in reversed(raw_timeline):  # Newest-first so recent incident activity appears first
        if selected_set is not None and report_module(t["source_module"]) not in selected_set:
            continue
        tk = tuple(t.get(field) for field in (
            "timestamp_utc", "original_timestamp", "timezone_info", "source_module", "category",
            "user", "summary", "source_ref", "severity", "evidence_id", "marker", "notes",
        ))
        if tk not in seen_t:
            seen_t.add(tk)
            timeline.append(t)

    module_results: dict[str, list] = {module: [] for module in selected or ()}
    for scan in analysis_results(db, case_id, selected_set):
        module_results.setdefault(scan["module"], []).append(scan)

    return {
        "generated_at_utc": utc_now_iso(),
        "case": case,
        "system_info": system_info,
        "tools": [t.model_dump() for t in tools if t.status == "Available"],
        "evidence": evidence,
        "chain_of_custody": custody,
        "findings": findings,
        "timeline": timeline,
        "notes": db.list_notes(case_id),
        "module_results": module_results,
        "methodology": (
            "This report compiles recorded analysis results, findings, timeline events, and registered evidence. "
            "The evidence inventory shows the hashes and verification status recorded for each item."
        ),
        "limitations": (
            "Linux filesystems do not universally preserve file creation (birth) timestamps. "
            "Shell history entries reflect recorded commands and do not independently prove execution. "
            "Temporal correlation across timeline events does not establish causation. "
            "Modules requiring external utilities (e.g., Volatility 3 symbols, Sleuth Kit, ExifTool) "
            "only report results where those dependencies were available. "
            "Reports contain collected records. Collection limits, access permissions, and parser support "
            "affect what is available. Older scans may have saved only summaries."
        ),
        "conclusion": analyst_conclusion.strip(),
    }


def _html_report(
    data: dict[str, Any], preview: bool = False, *, browser_watermark: bool = True, pdf: bool = False
) -> str:
    c = data["case"]
    ev_rows = "".join(
        f"<tr><td>{html.escape(e['evidence_id'])}</td><td>{html.escape(e['name'])}</td>"
        f"<td>{html.escape(e['evidence_type'])}</td><td>{e['size_bytes']}</td>"
        f"<td><code>{html.escape(e['sha256'])}</code></td><td>{'Verified' if e['verified'] else 'Pending'}</td></tr>"
        for e in data["evidence"]
    ) or "<tr><td colspan='6'>No evidence registered.</td></tr>"

    coc_rows = "".join(
        f"<tr><td>{html.escape(x['event_time'][:19])}</td><td>{html.escape(x['evidence_id'])}</td>"
        f"<td>{html.escape(x['action_performed'])}</td><td>{html.escape(x['collected_by'])}</td>"
        f"<td>{html.escape(x['verification_status'])}</td></tr>"
        for x in data["chain_of_custody"]
    ) or "<tr><td colspan='5'>No Chain of Custody records.</td></tr>"

    f_rows = "".join(
        f"<tr><td>{html.escape(f['module'])}</td><td>{html.escape(f['category'])}</td>"
        f"<td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td>"
        f"<td>{html.escape(f['description'])}</td><td><code>{html.escape(f['source_ref'])}</code></td></tr>"
        for f in (data["findings"][:150] if preview else data["findings"])
    ) or "<tr><td colspan='6'>No findings recorded for selected modules.</td></tr>"

    tl_rows = "".join(
        f"<tr><td>{html.escape(t['timestamp_utc'])}</td><td>{html.escape(t['source_module'])}</td>"
        f"<td>{html.escape(t['category'])}</td><td>{html.escape(t['summary'])}</td>"
        f"<td>{html.escape(t.get('user') or '')}</td><td>{html.escape(t.get('source_ref') or '')}</td></tr>"
        for t in (data["timeline"][:150] if preview else data["timeline"])
    ) or "<tr><td colspan='6'>No timeline events recorded.</td></tr>"

    module_blocks = []
    for module, scans in data.get("module_results", {}).items():
        module_blocks.append(f"<h3>{html.escape(MODULE_TITLES.get(module, module))}</h3>")
        if not scans:
            module_blocks.append("<p>No detailed scan results saved for this module.</p>")
        for number, scan, sections in numbered_scans(scans[:3] if preview else scans):
            module_blocks.append(f"<h4>Scan {number} - {html.escape(scan['summary'])}</h4><p>{html.escape(_scan_context(scan))}</p>")
            for title, rows, first in sections:
                module_blocks.append(f"<p><b>{html.escape(title)} ({len(rows)})</b></p>")
                if first:
                    module_blocks.append(f"<p>Same records as scan {first} in this module.</p>")
                elif rows:
                    display_rows = rows[:12] if preview else rows
                    body = "".join(f"<tr><td>{html.escape(k)}</td><td>{html.escape(v)}</td></tr>" for k, v in display_rows)
                    module_blocks.append(f"<table><tr><th>Field or record</th><th>Details</th></tr>{body}</table>")
    preview_note = (
        "<p><b>Preview:</b> Up to 150 findings and events, three scans per module, and 12 rows per scan table. "
        "Export PDF or HTML to include all recorded results.</p>"
    ) if preview else ""
    conclusion = data.get("conclusion", "")
    conclusion_section = f'<h2 id="conclusion">8. Conclusion</h2><p>{html.escape(conclusion)}</p>' if conclusion else ""
    section_links = [
        ("scope", "Scope & Case Description"), ("evidence", "Evidence Inventory & Cryptographic Hashes"),
        ("custody", "Chain of Custody"), ("findings", "Forensic Findings"), ("timeline", "Timeline"),
        ("module-results", "Selected Module Results"), ("methodology", "Analysis Methodology & Limitations"),
    ]
    if conclusion:
        section_links.append(("conclusion", "Conclusion"))
    index = "".join(f'<li><a href="#{key}">{html.escape(label)}</a></li>' for key, label in section_links)
    break_before_scope = ' style="page-break-before: always"' if not browser_watermark and not preview else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Forensic Report - {html.escape(c['case_id'])}</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; margin: 36px; color: #111827; line-height: 1.5; }}
  h1, h2 {{ color: #2563eb; border-bottom: 1px solid #d1d5db; padding-bottom: 4px; }}
  table {{ border-collapse: collapse; width: 100%; margin: 12px 0 24px 0; font-size: 12px; }}
  th, td {{ border: 1px solid #d1d5db; padding: 6px 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f3f4f6; }}
  code {{ background: #f3f4f6; padding: 1px 4px; border-radius: 3px; word-break: break-all; }}
  .meta {{ margin: 10px 0 14px; }}
  .meta th {{ color: #475569; font-size: 9pt; background: #f1f5f9; }}
  .cover-index {{ margin-top: 4px; }}
  .cover-index a {{ color: #0f766e; text-decoration: none; }}
  @media print {{ #scope {{ break-before: page; }} }}
  {REPORT_BRANDING_CSS}
</style>
</head>
<body>
{report_watermark_html() if browser_watermark else ""}
{report_cover_html(REPORT_TITLE, pdf=pdf)}
{preview_note}
<h2>Case Details</h2>
<table class="meta" width="100%">
  <tr><th>Case ID</th><td>{html.escape(c['case_id'])}</td><th>Status</th><td>{html.escape(c['status'])}</td></tr>
  <tr><th>Case Title</th><td>{html.escape(c['title'])}</td><th>Generated (UTC)</th><td>{html.escape(data['generated_at_utc'][:19])}</td></tr>
  <tr><th>Investigator</th><td>{html.escape(c['investigator_name'])}</td><th>Organization</th><td>{html.escape(c['investigator_org'])}</td></tr>
</table>
<h2>Table of Contents</h2>
<ol class="cover-index">{index}</ol>

<h2 id="scope"{break_before_scope}>1. Scope &amp; Case Description</h2>
<p>{html.escape(c['description'] or 'No description provided.')}</p>

<h2 id="evidence">2. Evidence Inventory &amp; Cryptographic Hashes</h2>
<table>
  <tr><th>Evidence ID</th><th>Name</th><th>Type</th><th>Size</th><th>SHA-256</th><th>Status</th></tr>
  {ev_rows}
</table>

<h2 id="custody">3. Chain of Custody</h2>
<table>
  <tr><th>Timestamp (UTC)</th><th>Evidence ID</th><th>Action</th><th>Actor</th><th>Status</th></tr>
  {coc_rows}
</table>

<h2 id="findings">4. Forensic Findings</h2>
<table>
  <tr><th>Module</th><th>Category</th><th>Severity</th><th>Title</th><th>Description</th><th>Source Ref</th></tr>
  {f_rows}
</table>

<h2 id="timeline">5. Timeline</h2>
<table>
  <tr><th>Timestamp (UTC)</th><th>Module</th><th>Category</th><th>Summary</th><th>User</th><th>Source</th></tr>
  {tl_rows}
</table>

<h2 id="module-results">6. Selected Module Results</h2>
{''.join(module_blocks) or '<p>No detailed scan results saved for the selected modules.</p>'}

<h2 id="methodology">7. Analysis Methodology &amp; Limitations</h2>
<p><b>Methodology:</b> {html.escape(data['methodology'])}</p>
<p><b>Limitations:</b> {html.escape(data['limitations'])}</p>

{conclusion_section}
</body>
</html>"""


def generate_html_report(data: dict[str, Any], output_path: Path, *, preview: bool = False) -> Path:
    """Write the report preview and HTML export using the same data as PDF."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(_html_report(data, preview, browser_watermark=not preview), encoding="utf-8")
    return output_path


def _scan_context(scan: dict[str, Any]) -> str:
    parts = [f"{scan['created_at']} | {scan['status']}"]
    if scan["evidence_id"]:
        parts.append(f"Evidence {scan['evidence_id']}")
    if scan["tool_version"]:
        parts.append(f"Tool version {scan['tool_version']}")
    parts.extend(str(warning) for warning in scan["warnings"] or ())
    return " | ".join(parts)


def generate_pdf_report(data: dict[str, Any], output_path: Path) -> Path:
    """Generate a professional, structured forensic PDF report (ReportLab with PySide6 QPrinter fallback)."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.pdfgen import canvas
        from reportlab.platypus import (
            CondPageBreak,
            PageBreak,
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            LongTable,
            TableStyle,
        )
    except ImportError:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        write_branded_qt_pdf(_html_report(data, browser_watermark=False, pdf=True), output_path)
        return output_path

    c = data["case"]

    class NumberedCanvas(canvas.Canvas):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self._saved_page_states: list[dict] = []

        def showPage(self) -> None:
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self) -> None:
            num_pages = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self._draw_chrome(num_pages)
                super().showPage()
            super().save()

        def _draw_chrome(self, page_count: int) -> None:
            self.saveState()
            self.setFont("Helvetica", 8)
            self.setFillColor(colors.HexColor("#64748b"))
            if self._pageNumber > 1:
                self.drawString(18 * mm, A4[1] - 12 * mm, "Linux Forensic Examiner")
                self.drawRightString(A4[0] - 18 * mm, A4[1] - 12 * mm, f"Case {c['case_id']}")
                self.line(18 * mm, A4[1] - 14 * mm, A4[0] - 18 * mm, A4[1] - 14 * mm)
            self.line(18 * mm, 15 * mm, A4[0] - 18 * mm, 15 * mm)
            self.drawString(18 * mm, 10 * mm, f"Generated (UTC): {data['generated_at_utc'][:19]}")
            self.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {self._pageNumber} of {page_count}")
            self.restoreState()

    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
        title=f"Forensic Report {c['case_id']}",
    )
    styles = getSampleStyleSheet()
    style_h2 = ParagraphStyle(
        "LfsH2", parent=styles["Heading2"], fontSize=12.5, textColor=colors.HexColor("#0f172a"),
        spaceBefore=10, spaceAfter=4, keepWithNext=True,
    )
    style_toc = ParagraphStyle(
        "LfsToc", parent=styles["Normal"], fontSize=8.5, leading=11, textColor=colors.HexColor("#2563eb"), fontName="Helvetica-Bold"
    )
    style_cell = ParagraphStyle("LfsCell", parent=styles["Normal"], fontSize=8, leading=10)
    style_cell_bold = ParagraphStyle("LfsCellBold", parent=style_cell, fontName="Helvetica-Bold", textColor=colors.white)
    style_scan_context = ParagraphStyle("LfsScanContext", parent=style_cell, keepWithNext=True)
    style_table_heading = ParagraphStyle("LfsTableHeading", parent=styles["Heading5"], keepWithNext=True)

    def _p(val: Any, bold: bool = False) -> Paragraph:
        text = html.escape("" if val is None else str(val))
        return Paragraph("<br/>".join(text.splitlines()), style_cell_bold if bold else style_cell)

    def _styled_table(rows: list[list[Any]], col_widths: list[float], header_hex: str = "#1e293b") -> LongTable:
        tbl = LongTable(rows, colWidths=col_widths, repeatRows=1, splitInRow=1)
        tbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_hex)),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), reportlab_table_stripes()),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ])
        )
        return tbl

    story: list[Any] = reportlab_cover(REPORT_TITLE)
    avail_w = doc.width - 12

    story.append(Paragraph("Case Details", style_h2))
    meta_rows = [
        [_p("Case ID"), _p(c["case_id"]), _p("Status"), _p(c["status"])],
        [_p("Title"), _p(c["title"]), _p("Type"), _p(c.get("investigation_type", ""))],
        [_p("Investigator"), _p(c.get("investigator_name", "")), _p("Organization"), _p(c.get("investigator_org", ""))],
        [_p("Created (UTC)"), _p(c["created_at"][:19]), _p("Generated (UTC)"), _p(data["generated_at_utc"][:19])],
    ]
    meta = LongTable(meta_rows, colWidths=[avail_w * fraction for fraction in (.16, .34, .18, .32)], splitInRow=1)
    meta.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd5e1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#e2e8f0")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f1f5f9")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(meta)
    story.append(Spacer(1, 10))

    # Executive Summary KPI Box
    sev_counts = Counter(f["severity"] for f in data["findings"])
    kpi_rows = [
        [_p("Unique Findings", True), _p("High / Critical", True), _p("Medium", True), _p("Timeline Events", True), _p("Available Tools", True)],
        [
            _p(len(data["findings"])),
            _p(sev_counts.get("High", 0) + sev_counts.get("Critical", 0)),
            _p(sev_counts.get("Medium", 0)),
            _p(len(data["timeline"])),
            _p(len(data.get("tools", []))),
        ],
    ]
    story.append(_styled_table(kpi_rows, [avail_w / 5.0] * 5, "#2563eb"))
    story.append(Spacer(1, 10))

    # Build dynamic section list & Page-1 Clickable Table of Contents
    has_evidence = bool(data["evidence"])
    has_custody = bool(data["chain_of_custody"])
    has_notes = bool(data.get("notes"))

    toc_entries: list[tuple[int, str, str]] = []
    sec = 1
    toc_entries.append((sec, "Scope & Case Description", "1 record")); sec += 1
    toc_entries.append((sec, "Examination Environment & Forensic Tools", f"{len(data.get('tools', []))} tools")); sec += 1
    if has_evidence:
        toc_entries.append((sec, "Evidence Inventory & Cryptographic Hashes", f"{len(data['evidence'])} items")); sec += 1
    if has_custody:
        toc_entries.append((sec, "Chain of Custody Log", f"{len(data['chain_of_custody'])} entries")); sec += 1
    toc_entries.append((sec, "Findings Summary by Module & Severity", f"{len(data['findings'])} unique")); sec += 1
    toc_entries.append((sec, "Detailed Findings", f"{len(data['findings'])} shown")); sec += 1
    toc_entries.append((sec, "Timeline", f"{len(data['timeline'])} shown")); sec += 1
    module_results = data.get("module_results", {})
    toc_entries.append((sec, "Selected Module Results", f"{sum(map(len, module_results.values()))} scans")); sec += 1
    if has_notes:
        toc_entries.append((sec, "Investigator Notes", f"{len(data['notes'])} notes")); sec += 1
    conclusion = data.get("conclusion", "")
    closing_title = "Methodology & Limitations"
    if conclusion:
        closing_title = "Methodology, Limitations & Conclusion"
    toc_entries.append((sec, closing_title, "Summary"))

    story.append(Paragraph("Table of Contents", style_h2))
    toc_tbl_rows = [[_p("#", True), _p("Report Section", True), _p("Records", True)]]
    for s_no, s_title, s_cnt in toc_entries:
        toc_tbl_rows.append([
            _p(s_no),
            Paragraph(f'<a href="#sec_{s_no}">{html.escape(s_title)}</a>', style_toc),
            _p(s_cnt),
        ])
    story.append(_styled_table(toc_tbl_rows, [avail_w * 0.08, avail_w * 0.68, avail_w * 0.24], "#1e293b"))
    story.append(PageBreak())

    s_idx = 1

    # Scope
    story.append(Paragraph(f'<a name="sec_{s_idx}"/>{s_idx}. Scope & Case Description', style_h2))
    s_idx += 1
    story.append(Paragraph(html.escape(c["description"] or "No case description provided."), styles["Normal"]))
    story.append(Spacer(1, 8))

    # Workstation & Tools
    story.append(Paragraph(f'<a name="sec_{s_idx}"/>{s_idx}. Examination Environment & Forensic Tools', style_h2))
    s_idx += 1
    sys_info = data.get("system_info", {})
    story.append(
        Paragraph(
            html.escape(
                f"Host OS: {sys_info.get('os')} ({sys_info.get('distro')}) | Kernel: {sys_info.get('os_release')} | "
                f"Arch: {sys_info.get('architecture')} | Python: {sys_info.get('python_version')}"
            ),
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 4))
    tool_rows = [[_p("Tool", True), _p("Category", True), _p("Version", True), _p("Path", True)]]
    for t in data.get("tools", []):
        tool_rows.append([_p(t["name"]), _p(t["category"]), _p(t["version"]), _p(t["path"])])
    if len(tool_rows) > 1:
        story.append(_styled_table(tool_rows, [avail_w * 0.25, avail_w * 0.20, avail_w * 0.28, avail_w * 0.27], "#334155"))
    else:
        story.append(Paragraph("No available external tools were recorded.", styles["Normal"]))
    story.append(Spacer(1, 8))

    # Evidence Inventory & Hashes (only when records exist)
    if has_evidence:
        story.append(Paragraph(f'<a name="sec_{s_idx}"/>{s_idx}. Evidence Inventory & Cryptographic Hashes', style_h2))
        s_idx += 1
        ev_rows = [[_p("ID", True), _p("Name", True), _p("Type", True), _p("Size (B)", True), _p("SHA-256", True), _p("Status", True)]]
        for e in data["evidence"]:
            ev_rows.append([
                _p(e["evidence_id"]),
                _p(e["name"]),
                _p(e["evidence_type"]),
                _p(e["size_bytes"]),
                _p(e["sha256"]),
                _p("Verified" if e["verified"] else "Pending"),
            ])
        story.append(_styled_table(ev_rows, [avail_w * 0.12, avail_w * 0.16, avail_w * 0.16, avail_w * 0.10, avail_w * 0.36, avail_w * 0.10], "#2563eb"))
        story.append(Spacer(1, 8))

    # Chain of Custody (only when records exist)
    if has_custody:
        story.append(Paragraph(f'<a name="sec_{s_idx}"/>{s_idx}. Chain of Custody Log', style_h2))
        s_idx += 1
        coc_rows = [[_p("Timestamp (UTC)", True), _p("Evidence ID", True), _p("Action", True), _p("Actor", True), _p("Status", True)]]
        for x in data["chain_of_custody"]:
            coc_rows.append([
                _p(x["event_time"][:19]),
                _p(x["evidence_id"]),
                _p(x["action_performed"]),
                _p(x["collected_by"]),
                _p(x["verification_status"]),
            ])
        story.append(_styled_table(coc_rows, [avail_w * 0.20, avail_w * 0.15, avail_w * 0.32, avail_w * 0.18, avail_w * 0.15], "#1e293b"))
        story.append(Spacer(1, 8))

    # Findings Summary by Module & Severity
    story.append(Paragraph(f'<a name="sec_{s_idx}"/>{s_idx}. Findings Summary by Module & Severity', style_h2))
    s_idx += 1
    mod_sev: dict[str, Counter[str]] = {}
    for f in data["findings"]:
        mod_sev.setdefault(f["module"], Counter())[f["severity"]] += 1
    sum_rows = [[_p("Module", True), _p("High / Critical", True), _p("Medium", True), _p("Low", True), _p("Info", True), _p("Unique Total", True)]]
    for mod_name, cnts in sorted(mod_sev.items()):
        tot = sum(cnts.values())
        sum_rows.append([_p(mod_name), _p(cnts.get("High", 0) + cnts.get("Critical", 0)), _p(cnts.get("Medium", 0)), _p(cnts.get("Low", 0)), _p(cnts.get("Info", 0)), _p(tot)])
    if len(sum_rows) == 1:
        sum_rows.append([_p("-"), _p(0), _p(0), _p(0), _p(0), _p(0)])
    story.append(_styled_table(sum_rows, [avail_w * 0.35, avail_w * 0.13, avail_w * 0.13, avail_w * 0.13, avail_w * 0.13, avail_w * 0.13], "#1e293b"))
    story.append(Spacer(1, 8))

    # Detailed Forensic Findings (deduplicated)
    story.append(Paragraph(f'<a name="sec_{s_idx}"/>{s_idx}. Detailed Findings', style_h2))
    s_idx += 1
    f_rows = [[_p("Module", True), _p("Severity", True), _p("Title & Details", True), _p("Source Reference", True)]]
    for f in data["findings"]:
        rep = f.get("_repeat_count", 1)
        rep_tag = f" [x{rep}]" if rep > 1 else ""
        detail_txt = f"{f['title']}{rep_tag}\n{f['description']}"
        f_rows.append([_p(f["module"]), _p(f["severity"]), _p(detail_txt), _p(f["source_ref"])])
    if len(f_rows) == 1:
        f_rows.append([_p("-"), _p("-"), _p("No findings recorded for selected modules."), _p("-")])
    story.append(_styled_table(f_rows, [avail_w * 0.18, avail_w * 0.11, avail_w * 0.45, avail_w * 0.26], "#2563eb"))
    story.append(Spacer(1, 8))

    # Recent Chronological Timeline (deduplicated, newest first)
    story.append(Paragraph(f'<a name="sec_{s_idx}"/>{s_idx}. Timeline', style_h2))
    s_idx += 1
    tl_rows = [[_p("Timestamp (UTC)", True), _p("Module", True), _p("Category", True), _p("Summary", True)]]
    for t in data["timeline"]:
        detail = [t["summary"]]
        for label, key in (
            ("User", "user"), ("Source", "source_ref"), ("Original timestamp", "original_timestamp"),
            ("Timezone", "timezone_info"), ("Severity", "severity"), ("Evidence", "evidence_id"),
            ("Marker", "marker"), ("Notes", "notes"),
        ):
            if t.get(key):
                detail.append(f"{label}: {t[key]}")
        tl_rows.append([_p(t["timestamp_utc"]), _p(t["source_module"]), _p(t["category"]), _p("\n".join(detail))])
    if len(tl_rows) == 1:
        tl_rows.append([_p("-"), _p("-"), _p("-"), _p("No timeline events recorded.")])
    story.append(_styled_table(tl_rows, [avail_w * 0.20, avail_w * 0.18, avail_w * 0.18, avail_w * 0.44], "#334155"))
    story.append(Spacer(1, 8))

    story.append(Paragraph(f'<a name="sec_{s_idx}"/>{s_idx}. Selected Module Results', style_h2))
    s_idx += 1
    if not module_results:
        story.append(Paragraph("No detailed scan results saved for the selected modules.", styles["Normal"]))
    for module, scans in module_results.items():
        story.append(CondPageBreak(100 if scans else 42))
        story.append(Paragraph(html.escape(MODULE_TITLES.get(module, module)), styles["Heading3"]))
        if not scans:
            story.append(Paragraph("No detailed scan results saved for this module.", styles["Normal"]))
        for number, scan, sections in numbered_scans(scans):
            if number > 1:
                story.append(CondPageBreak(76))
            story.append(Paragraph(f"Scan {number} - {html.escape(scan['summary'])}", styles["Heading4"]))
            story.append(Paragraph(html.escape(_scan_context(scan)), style_scan_context if sections else style_cell))
            for title, rows, first in sections:
                caption_style = style_table_heading if rows else style_cell
                story.append(Paragraph(f"{html.escape(title)} ({len(rows)})", caption_style))
                if first:
                    story.append(_p(f"Same records as scan {first} in this module."))
                elif rows:
                    table = [[_p("Field or record", True), _p("Details", True)]]
                    table.extend([_p(key), _p(value)] for key, value in rows)
                    story.append(_styled_table(table, [avail_w * 0.23, avail_w * 0.77], "#334155"))
            story.append(Spacer(1, 8))

    # Investigator Notes
    if has_notes:
        story.append(Paragraph(f'<a name="sec_{s_idx}"/>{s_idx}. Investigator Notes', style_h2))
        s_idx += 1
        for n in data["notes"]:
            story.append(Paragraph(f"<b>{html.escape(n['title'])}</b> ({html.escape(n['created_at'][:19])}): {html.escape(n['content'])}", styles["Normal"]))
        story.append(Spacer(1, 8))

    # Methodology, Limitations & Conclusion
    story.append(Paragraph(f'<a name="sec_{s_idx}"/>{s_idx}. {html.escape(closing_title)}', style_h2))
    story.append(Paragraph(f"<b>Methodology:</b> {html.escape(data['methodology'])}", styles["Normal"]))
    story.append(Spacer(1, 4))
    story.append(Paragraph(f"<b>Limitations:</b> {html.escape(data['limitations'])}", styles["Normal"]))
    if conclusion:
        story.append(Spacer(1, 6))
        story.append(Paragraph(f"<b>Conclusion:</b> {html.escape(conclusion)}", styles["Normal"]))

    doc.build(story, canvasmaker=NumberedCanvas,
              onFirstPage=draw_reportlab_watermark, onLaterPages=draw_reportlab_watermark)
    return output_path


def export_report(
    db: DatabaseManager,
    case_id: str,
    fmt: str,
    output_path: Path,
    tools: list[ToolStatusModel],
    system_info: dict[str, str],
    selected_modules: list[str] | None = None,
    conclusion: str = "",
) -> tuple[Path, str]:
    """Generate PDF, HTML, CSV, or JSON report, compute its SHA-256, and record in DB."""
    data = collect_report_data(db, case_id, tools, system_info, selected_modules, conclusion)
    fmt_u = fmt.upper()
    if fmt_u == "PDF":
        generate_pdf_report(data, output_path)
    elif fmt_u == "HTML":
        generate_html_report(data, output_path)
    elif fmt_u == "JSON":
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    elif fmt_u == "CSV":
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["Module", "Category", "Severity", "Title", "Description", "Source Ref", "Timestamp"])
            for f in data["findings"]:
                w.writerow([f["module"], f["category"], f["severity"], f["title"], f["description"], f["source_ref"], f["timestamp"]])
    else:
        raise ValueError(f"Unsupported format: {fmt}")

    report_hash = calculate_file_hashes(output_path, ("sha256",))["sha256"]
    db.record_report(
        case_id=case_id,
        title=f"Forensic Report ({case_id})",
        fmt=fmt_u,
        output_path=str(output_path),
        report_sha256=report_hash,
        investigator=data["case"].get("investigator_name", ""),
    )
    db.append_audit_log("REPORT_GENERATED", f"Generated {fmt_u} report {output_path.name} (SHA256={report_hash[:16]}...)", case_id)
    return output_path, report_hash
