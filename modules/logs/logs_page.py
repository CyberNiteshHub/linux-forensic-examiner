"""Module 11: Linux Log Forensics — GUI Page with Forensic Breakdown & Structured Report."""

from __future__ import annotations

import csv
import html
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.app_context import AppContext
from app.models.forensic_models import FindingModel, TimelineEventModel
from modules.logs.logs_service import analyze_linux_logs, query_systemd_journal
from modules.reporting.report_branding import REPORT_BRANDING_CSS, report_cover_html, report_watermark_html, write_branded_qt_pdf
from modules.timeline.timeline_service import format_timeline_utc
from ui.components.common_widgets import CardFrame, ForensicTable, MetricCard, PageHeader, open_file_detached, prompt_case_details_dialog

from ui.components.desktop_files import report_save_directory


LOG_COLS = ["Timestamp", "Category", "Severity", "User", "Source IP", "Process", "Message", "Source File"]


def _display_log_timestamp(event: dict) -> str:
    utc = format_timeline_utc(event.get("timestamp_utc") or "")
    if utc:
        return f"{utc[:19]} UTC"
    original = event.get("raw_ts")
    return f"{original} (unresolved)" if original else ""


class LogsPage(QWidget):
    """Interactive Linux log forensics viewer with KPI summary, category/severity filters, detail pane & PDF report."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._events: list[dict] = []
        self._filtered: list[dict] = []
        self._build_ui()
        self.ctx.data_updated.connect(self._on_external_update)
        self._on_external_update("full_triage")

    def _on_external_update(self, source: str) -> None:
        if source in ("bundle_import", "full_triage") and "logs" in self.ctx.triage_cache:
            res = self.ctx.triage_cache["logs"]
            if isinstance(res, dict) and "events" in res:
                self._events = res["events"]
                self._apply_filter()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)

        layout.addWidget(
            PageHeader(
                "Log Analysis",
                "Search and analyze Linux logs.",
                badge_text="Forensic Log Analyzer",
                badge_type="success",
            )
        )

        # KPI Strip
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        self.kpi_total = MetricCard("Total Events", "0")
        self.kpi_fail = MetricCard("Failed Logins", "0")
        self.kpi_ok = MetricCard("Auth Success", "0")
        self.kpi_sudo = MetricCard("Sudo / Privilege", "0")
        self.kpi_fw = MetricCard("Firewall / Kernel", "0")
        for c in (self.kpi_total, self.kpi_fail, self.kpi_ok, self.kpi_sudo, self.kpi_fw):
            kpi_row.addWidget(c)
        layout.addLayout(kpi_row)

        ctrl = CardFrame()
        cl = QHBoxLayout(ctrl)
        cl.setContentsMargins(14, 10, 14, 10)
        self.ed_path = QLineEdit()
        self.ed_path.setPlaceholderText("Path to Linux root, /var/log directory, or single log file...")
        btn_dir = QPushButton("Browse Dir...")
        btn_dir.clicked.connect(self._browse_dir)
        btn_file = QPushButton("Browse File...")
        btn_file.clicked.connect(self._browse_file)
        btn_auto = QPushButton("Auto-Scan System Logs")
        btn_auto.setObjectName("AutoButton")
        btn_auto.setToolTip("Automatically scan this computer's /var/log and live system logs")
        btn_auto.clicked.connect(self._auto_detect)
        btn_run = QPushButton("Scan Selected File / Folder")
        btn_run.setObjectName("PrimaryButton")
        btn_run.setToolTip("Scan the custom log file or folder selected in the path box")
        btn_run.clicked.connect(self._run)
        btn_journal = QPushButton("Load Live System Journal")
        btn_journal.setToolTip("Read live background logs directly from Linux systemd (journalctl)")
        btn_journal.clicked.connect(self._run_journal)
        btn_exp = QPushButton("Export Log Report")
        btn_exp.clicked.connect(self._export)
        cl.addWidget(QLabel("Log Source:"))
        cl.addWidget(self.ed_path, 1)
        cl.addWidget(btn_dir)
        cl.addWidget(btn_file)
        cl.addWidget(btn_auto)
        cl.addWidget(btn_run)
        cl.addWidget(btn_journal)
        cl.addWidget(btn_exp)
        layout.addWidget(ctrl)
        source_time = QHBoxLayout()
        self.ed_year = QLineEdit()
        self.ed_year.setPlaceholderText("e.g. 2024")
        self.ed_year.setMaximumWidth(100)
        self.ed_offset = QLineEdit()
        self.ed_offset.setPlaceholderText("e.g. +05:30")
        self.ed_offset.setMaximumWidth(110)
        source_time.addWidget(QLabel("Source year (optional)"))
        source_time.addWidget(self.ed_year)
        source_time.addWidget(QLabel("Source UTC offset (optional)"))
        source_time.addWidget(self.ed_offset)
        source_time.addStretch()
        layout.addLayout(source_time)

        fbar = QHBoxLayout()
        self.cmb_cat = QComboBox()
        self.cmb_cat.addItems([
            "All Categories",
            "Failed Authentication",
            "Authentication Success",
            "Sudo Execution",
            "Firewall",
            "Service Failure",
            "Kernel Error",
            "Kernel USB",
            "Systemd Service",
            "General System Log",
        ])
        self.cmb_cat.currentTextChanged.connect(self._apply_filter)

        self.cmb_sev = QComboBox()
        self.cmb_sev.addItems(["All Severities", "Medium", "Low", "Info"])
        self.cmb_sev.currentTextChanged.connect(self._apply_filter)

        self.ed_search = QLineEdit()
        self.ed_search.setPlaceholderText("Search by user, IP address, process, or log message...")
        self.ed_search.textChanged.connect(self._apply_filter)
        fbar.addWidget(QLabel("Category:"))
        fbar.addWidget(self.cmb_cat)
        fbar.addWidget(QLabel("Severity:"))
        fbar.addWidget(self.cmb_sev)
        fbar.addWidget(self.ed_search, 1)
        layout.addLayout(fbar)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.tbl = ForensicTable(LOG_COLS)
        self.tbl.itemSelectionChanged.connect(self._on_select)
        splitter.addWidget(self.tbl)

        self.detail_box = QTextEdit()
        self.detail_box.setReadOnly(True)
        self.detail_box.setMaximumHeight(140)
        self.detail_box.setPlaceholderText("Select any log row above to inspect its full forensic breakdown and raw original log line...")
        splitter.addWidget(self.detail_box)
        splitter.setSizes([420, 140])
        layout.addWidget(splitter, 1)

    def _browse_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Select Log Directory")
        if d:
            self.ed_path.setText(d)

    def _browse_file(self) -> None:
        f, _ = QFileDialog.getOpenFileName(self, "Select Log File")
        if f:
            self.ed_path.setText(f)

    def _auto_detect(self) -> None:
        self.ed_path.setText("/var/log")
        self._scan_logs(Path("/var/log"), use_journal_fallback=True)

    def _run(self) -> None:
        raw_target = self.ed_path.text().strip()
        if not raw_target or not Path(raw_target).exists():
            QMessageBox.warning(self, "Invalid Path", "Select an existing log file or directory.")
            return
        self._scan_logs(Path(raw_target))

    def _scan_logs(self, target: Path, *, use_journal_fallback: bool = False) -> None:
        case_id = self.ctx.current_case_id
        raw_year = self.ed_year.text().strip()
        raw_offset = self.ed_offset.text().strip()
        try:
            year = int(raw_year) if raw_year else None
            if year is not None and not 1 <= year <= 9999:
                raise ValueError
            source_timezone = None
            if raw_offset:
                if raw_offset.upper() in {"UTC", "Z"}:
                    source_timezone = timezone.utc
                else:
                    if not re.fullmatch(r"[+-](?:[01][0-9]|2[0-3]):[0-5][0-9]", raw_offset):
                        raise ValueError
                    source_timezone = datetime.fromisoformat(f"2000-01-01T00:00:00{raw_offset}").tzinfo
        except ValueError:
            QMessageBox.warning(self, "Invalid Log Time Hint", "Enter a year from 1 to 9999 and a source UTC offset like +05:30, or leave either field blank.")
            return

        def _work(progress_cb, is_cancelled):
            progress_cb(30, f"Reading logs in {target.name}...")
            result = analyze_linux_logs(target, year, source_timezone=source_timezone)
            if use_journal_fallback and not result["events"]:
                return {"events": query_systemd_journal(), "summary": "Live systemd journal"}
            return result

        def _done(res: dict) -> None:
            summary = res.get("summary") or f"Parsed {len(res['events'])} log entries from {target}"
            self._save_results(case_id, res, summary)

        self.ctx.task_manager.submit("logs", "Scan Linux logs", _work, case_id=case_id, on_finished=_done)

    def _save_results(self, case_id: str, res: dict, summary: str) -> None:
        events = res["events"]
        if case_id:
            with self.ctx.db.transaction():
                self.ctx.db.record_analysis_result(case_id, "logs", summary, res, warnings=res.get("warnings"))
                timeline = []
                for event in events:
                    timestamp = event.get("timestamp_utc") or ""
                    original = event.get("raw_ts") or timestamp
                    category = event.get("category", "")
                    process = event.get("process", "")
                    message = event.get("message", "")
                    source = event.get("source", "")
                    severity = event.get("severity", "Info")
                    if severity in ("Critical", "High", "Medium"):
                        self.ctx.db.add_finding(FindingModel(
                            case_id=case_id, module="logs", category=category, title=f"{category} ({process})",
                            description=message, severity=severity, source_ref=source, timestamp=timestamp,
                        ))
                    if timestamp or original:
                        timeline.append(TimelineEventModel(
                            case_id=case_id, timestamp_utc=timestamp, original_timestamp=original, source_module="logs",
                            category=category, user=event.get("user", ""), summary=message, source_ref=source,
                            severity=severity, timezone_info="UTC" if timestamp else "Unresolved",
                        ))
                self.ctx.db.add_timeline_events(timeline)
        if self.ctx.current_case_id == case_id:
            self._events = events
            self.ctx.triage_cache["logs"] = res
            self._apply_filter()
            self.ctx.notify_data_updated("logs")
            if res.get("warnings"):
                self.ctx.status_message.emit(" ".join(res["warnings"]))

    def _apply_filter(self) -> None:
        cat = self.cmb_cat.currentText()
        sev = self.cmb_sev.currentText()
        q = self.ed_search.text().strip().lower()

        cats = Counter(e.get("category", "") for e in self._events)
        self.kpi_total.set_value(str(len(self._events)))
        self.kpi_fail.set_value(str(cats.get("Failed Authentication", 0)))
        self.kpi_ok.set_value(str(cats.get("Authentication Success", 0)))
        self.kpi_sudo.set_value(str(cats.get("Sudo Execution", 0)))
        self.kpi_fw.set_value(str(cats.get("Firewall", 0) + cats.get("Kernel Error", 0)))

        filtered: list[dict] = []
        rows = []
        for e in self._events:
            if cat != "All Categories" and e.get("category") != cat:
                continue
            if sev != "All Severities" and e.get("severity") != sev:
                continue
            blob = (e.get("process", "") + e.get("category", "") + e.get("user", "") + e.get("source_ip", "") + e.get("message", "")).lower()
            if q and q not in blob:
                continue
            filtered.append(e)
            rows.append([
                _display_log_timestamp(e),
                e.get("category", ""),
                e.get("severity", ""),
                e.get("user", ""),
                e.get("source_ip", ""),
                e.get("process", ""),
                e.get("message", ""),
                e.get("source", ""),
            ])
        self._filtered = filtered
        self.tbl.populate(rows, row_data=filtered)
        self.detail_box.clear()

    def _on_select(self) -> None:
        row = self.tbl.currentRow()
        item = self.tbl.item(row, 0) if row >= 0 else None
        if item is None:
            return
        ev = item.data(Qt.ItemDataRole.UserRole)
        if not isinstance(ev, dict):
            return
        self.detail_box.setPlainText(
            f"Timestamp: {_display_log_timestamp(ev)}  |  "
            f"Category: {ev.get('category')}  |  Severity: {ev.get('severity')}\n"
            f"User: {ev.get('user') or 'N/A'}  |  Source IP: {ev.get('source_ip') or 'N/A'}  |  Process: {ev.get('process')}\n"
            f"Forensic Meaning: {ev.get('forensic_note', '')}\n"
            f"Source File: {ev.get('source')}\n"
            f"Raw Log Line:\n{ev.get('raw_line', ev.get('message', ''))}"
        )

    def _export(self) -> None:
        choices = ["PDF (.pdf)", "HTML (.html)", "CSV (.csv)", "JSON (.json)"]
        choice, ok = QInputDialog.getItem(self, "Export Linux Log Report", "Select report format:", choices, 0, False)
        if not ok or not choice:
            return
        ext = "pdf" if "PDF" in choice else ("html" if "HTML" in choice else ("json" if "JSON" in choice else "csv"))

        case_details = prompt_case_details_dialog(self, self.ctx.db, self.ctx.current_case_id)
        if case_details is None:
            return
        default_dir = report_save_directory()
        suggested = str(default_dir / f"linux_log_forensics_report.{ext}")

        path_str, _ = QFileDialog.getSaveFileName(self, f"Save {ext.upper()} Log Report", suggested, f"{ext.upper()} Files (*.{ext})")
        if not path_str:
            return
        out_path = Path(path_str).expanduser().resolve()
        if out_path.suffix.lower() != f".{ext}":
            out_path = out_path.with_suffix(f".{ext}")
        out_path.parent.mkdir(parents=True, exist_ok=True)

        if ext in ("pdf", "html"):
            event_limit = 400
            exported_count = min(len(self._filtered), event_limit)
            coverage = (
                f"<p>{exported_count} of {len(self._filtered)} matching events included.</p>"
                if exported_count < len(self._filtered) else ""
            )
            cats = Counter(e.get("category", "") for e in self._filtered)
            ips = Counter(e.get("source_ip", "") for e in self._filtered if e.get("source_ip"))
            users = Counter(e.get("user", "") for e in self._filtered if e.get("user"))
            now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

            ip_rows = "".join(f"<tr><td>{html.escape(ip)}</td><td>{cnt}</td></tr>" for ip, cnt in ips.most_common(15)) or "<tr><td colspan='2'>None extracted</td></tr>"
            user_rows = "".join(f"<tr><td>{html.escape(u)}</td><td>{cnt}</td></tr>" for u, cnt in users.most_common(15)) or "<tr><td colspan='2'>None extracted</td></tr>"
            log_rows = "".join(
                f"<tr><td>{html.escape(_display_log_timestamp(e))}</td>"
                f"<td>{html.escape(e.get('category', ''))}</td>"
                f"<td>{html.escape(e.get('severity', ''))}</td>"
                f"<td>{html.escape(e.get('user', ''))}</td>"
                f"<td>{html.escape(e.get('source_ip', ''))}</td>"
                f"<td>{html.escape(e.get('process', ''))}</td>"
                f"<td>{html.escape(e.get('message', '')[:160])}</td></tr>"
                for e in self._filtered[:event_limit]
            ) or "<tr><td colspan='7'>No matching log events.</td></tr>"

            full_html = f"""<!DOCTYPE html>
<html><head><meta charset='utf-8'><style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; color: #0f172a; font-size: 9pt; margin: 0; }}
  table.kpis {{ width: 100%; border-collapse: separate; border-spacing: 6px; margin: 10px 0; }}
  td.kpi {{ background: #f1f5f9; border: 1px solid #cbd5e1; padding: 8px; text-align: center; width: 20%; }}
  .kv {{ font-size: 14pt; font-weight: bold; color: #0d9488; }}
  .kl {{ font-size: 7.5pt; color: #475569; text-transform: uppercase; }}
  h2 {{ color: #0f766e; font-size: 11.5pt; border-bottom: 1.5px solid #cbd5e1; padding-bottom: 3px; margin-top: 14px; }}
  table.toc {{ width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 9pt; }}
  table.toc th {{ background: #1e293b; color: #ffffff; padding: 6px 8px; text-align: left; }}
  table.toc td {{ padding: 6px 8px; border: 1px solid #cbd5e1; }}
  table.data {{ width: 100%; border-collapse: collapse; margin-bottom: 10px; font-size: 7.5pt; }}
  table.data th {{ background: #1e293b; color: #ffffff; padding: 5px; text-align: left; border: 1px solid #334155; }}
  table.data td {{ padding: 4px 5px; border: 1px solid #cbd5e1; vertical-align: top; word-break: break-all; }}
  @page {{ size: A4 landscape; margin: 15mm; }}
  @media print {{ #sec_1 {{ break-before: page; }} }}
  {REPORT_BRANDING_CSS}
</style></head><body>
{report_watermark_html() if ext == "html" else ""}
{report_cover_html(
    "Log Forensics Investigation Report",
    f"Case {case_details['case_ref']}  |  {case_details['title']}",
    f"Investigator: {case_details['investigator_name']}  |  Generated: {now_utc}",
    f"Matching events: {len(self._filtered)} of {len(self._events)}",
    landscape=True,
    pdf=ext == "pdf",
)}
<table class='kpis' width='100%'><tr>
  <td class='kpi'><div class='kv'>{exported_count}</div><div class='kl'>Events Exported</div></td>
  <td class='kpi'><div class='kv'>{cats.get('Failed Authentication', 0)}</div><div class='kl'>Failed Logins</div></td>
  <td class='kpi'><div class='kv'>{cats.get('Authentication Success', 0)}</div><div class='kl'>Auth Success</div></td>
  <td class='kpi'><div class='kv'>{cats.get('Sudo Execution', 0)}</div><div class='kl'>Sudo Commands</div></td>
  <td class='kpi'><div class='kv'>{cats.get('Firewall', 0) + cats.get('Kernel Error', 0)}</div><div class='kl'>Firewall/Kernel</div></td>
</tr></table>
<h2>Table of Contents</h2>
<table class='toc' width='100%'>
  <tr><th style='width:8%;'>#</th><th style='width:68%;'>Report Section</th><th style='width:24%;'>Records</th></tr>
  <tr><td>1</td><td><a href='#sec_1' style='color:#0f766e;font-weight:bold;text-decoration:none;'>Top Extracted Source IPs &amp; Users</a></td><td>{len(ips)} IPs / {len(users)} Users</td></tr>
  <tr><td>2</td><td><a href='#sec_2' style='color:#0f766e;font-weight:bold;text-decoration:none;'>Log Events</a></td><td>{exported_count} events</td></tr>
</table>
<h2 id='sec_1'{" style='page-break-before: always'" if ext == "pdf" else ""}><a name='sec_1'></a>1. Top Extracted Source IPs &amp; Users</h2>
<table class='data'><tr><th>Top Source IP</th><th>Events</th></tr>{ip_rows}</table>
<table class='data'><tr><th>Top User</th><th>Events</th></tr>{user_rows}</table>
<h2 id='sec_2'><a name='sec_2'></a>2. Log Events</h2>
{coverage}
<table class='data'>
  <tr><th>Timestamp</th><th>Category</th><th>Severity</th><th>User</th><th>Source IP</th><th>Process</th><th>Message</th></tr>
  {log_rows}
</table>
</body></html>"""
            if ext == "html":
                out_path.write_text(full_html, encoding="utf-8")
            else:
                write_branded_qt_pdf(full_html, out_path, landscape=True)
        elif ext == "json":
            out_path.write_text(json.dumps(self._filtered, indent=2), encoding="utf-8")
        else:
            with open(out_path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(LOG_COLS)
                for r in range(self.tbl.rowCount()):
                    w.writerow([self.tbl.item(r, c).text() for c in range(len(LOG_COLS))])

        if QMessageBox.question(self, "Log Report Exported", f"Saved {ext.upper()} report to:\n{out_path}\n\nOpen now?") == QMessageBox.StandardButton.Yes:
            open_file_detached(out_path)

    def _run_journal(self) -> None:
        case_id = self.ctx.current_case_id

        def _work(progress_cb, is_cancelled):
            return query_systemd_journal()

        def _done(events):
            self._save_results(case_id, {"events": events}, "Live systemd journal")
            if not events:
                QMessageBox.information(self, "Systemd Journal", "No journal entries returned. Check journal access and systemd availability.")

        self.ctx.task_manager.submit("logs", "Read systemd journal", _work, case_id=case_id, on_finished=_done)
