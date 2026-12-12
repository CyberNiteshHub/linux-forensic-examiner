"""Reusable forensic UI components (cards, headers, tables, status banners, exports)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Sequence

from PySide6.QtCore import Qt, QThread
from PySide6.QtGui import QColor, QKeySequence, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from modules.reporting.report_branding import (
    REPORT_BRANDING_CSS,
    draw_reportlab_watermark,
    report_cover_html,
    report_watermark_html,
    reportlab_cover,
    reportlab_table_stripes,
    write_branded_qt_pdf,
)

from ui.components.desktop_files import open_file_detached, report_save_directory


class CardFrame(QFrame):
    """Styled card container."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")


class MetricCard(CardFrame):
    """Dashboard / summary KPI card."""

    def __init__(self, label: str, value: str = "0", subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(4)

        self.lbl_title = QLabel(label)
        self.lbl_title.setObjectName("MetricLabel")
        self.lbl_value = QLabel(value)
        self.lbl_value.setObjectName("MetricValue")
        self.lbl_sub = QLabel(subtitle)
        self.lbl_sub.setObjectName("PageSubtitle")

        layout.addWidget(self.lbl_title)
        layout.addWidget(self.lbl_value)
        if subtitle:
            layout.addWidget(self.lbl_sub)

    def set_value(self, value: str, subtitle: str | None = None) -> None:
        self.lbl_value.setText(value)
        if subtitle is not None:
            self.lbl_sub.setText(subtitle)


class PageHeader(QWidget):
    """Consistent module page header with title, subtitle, and optional status badge."""

    def __init__(
        self,
        title: str,
        subtitle: str,
        badge_text: str = "",
        badge_type: str = "success",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 8)

        left = QVBoxLayout()
        left.setSpacing(2)
        self.lbl_title = QLabel(title)
        self.lbl_title.setObjectName("PageTitle")
        self.lbl_sub = QLabel(subtitle)
        self.lbl_sub.setObjectName("PageSubtitle")
        self.lbl_sub.setWordWrap(True)
        left.addWidget(self.lbl_title)
        left.addWidget(self.lbl_sub)
        layout.addLayout(left, 1)

        # Keep badge attribute for backwards compatibility, but omit visual pill from header for a cleaner layout
        self.badge = QLabel(badge_text)
        self.badge.setVisible(False)


class ForensicTable(QTableWidget):
    """Standardized sortable, read-only forensic data table."""

    def __init__(self, columns: Sequence[str], parent: QWidget | None = None) -> None:
        super().__init__(0, len(columns), parent)
        self.setHorizontalHeaderLabels(list(columns))
        self.setAlternatingRowColors(True)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSortingEnabled(True)
        self.verticalHeader().setVisible(False)
        header = self.horizontalHeader()
        header.setMinimumSectionSize(90)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        self.resizeColumnsToContents()

    def populate(self, rows: list[list[Any]], *, row_data: list[Any] | None = None) -> None:
        self.setSortingEnabled(False)
        self.setRowCount(len(rows))
        for r_idx, row in enumerate(rows):
            for c_idx, val in enumerate(row):
                item = QTableWidgetItem("" if val is None else str(val))
                if c_idx == 0 and row_data is not None:
                    item.setData(Qt.ItemDataRole.UserRole, row_data[r_idx])
                self.setItem(r_idx, c_idx, item)
        self.resizeColumnsToContents()
        for c_idx in range(self.columnCount()):
            if self.columnWidth(c_idx) > 320:
                self.setColumnWidth(c_idx, 320)
        self.setSortingEnabled(True)

    def _selected_rows_indices(self) -> list[int]:
        return sorted({idx.row() for idx in self.selectionModel().selectedRows()}) if self.selectionModel() else []

    def _copy_cell(self) -> None:
        item = self.currentItem()
        if item is not None:
            QApplication.clipboard().setText(item.text())

    def _copy_rows(self) -> None:
        rows = self._selected_rows_indices()
        if not rows and self.currentRow() >= 0:
            rows = [self.currentRow()]
        if not rows:
            return
        lines = [
            "\t".join(self.item(r, c).text() if self.item(r, c) else "" for c in range(self.columnCount()))
            for r in rows
        ]
        QApplication.clipboard().setText("\n".join(lines))

    def _open_selectable_text(self) -> None:
        item = self.currentItem()
        if item is None:
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("Select / Copy Text")
        dlg.resize(520, 180)
        v = QVBoxLayout(dlg)
        txt = QTextEdit()
        txt.setReadOnly(True)
        txt.setPlainText(item.text())
        txt.selectAll()
        v.addWidget(txt)
        btn = QPushButton("Copy All & Close")
        btn.setObjectName("PrimaryButton")
        btn.clicked.connect(lambda: (QApplication.clipboard().setText(item.text()), dlg.accept()))
        v.addWidget(btn, 0, Qt.AlignmentFlag.AlignRight)
        dlg.exec()

    def keyPressEvent(self, event) -> None:
        if event.matches(QKeySequence.StandardKey.Copy):
            rows = self._selected_rows_indices()
            if len(rows) > 1:
                self._copy_rows()
            else:
                self._copy_cell()
            return
        if (event.modifiers() & Qt.KeyboardModifier.ControlModifier) and (event.modifiers() & Qt.KeyboardModifier.ShiftModifier) and event.key() == Qt.Key.Key_C:
            self._copy_rows()
            return
        super().keyPressEvent(event)

    def contextMenuEvent(self, event) -> None:
        item = self.itemAt(event.pos())
        if item is None:
            return
        self.setCurrentItem(item)
        menu = QMenu(self)
        act_cell = menu.addAction("Copy Cell Value  (Ctrl+C)")
        act_row = menu.addAction("Copy Full Row  (Ctrl+Shift+C)")
        act_sel = menu.addAction("Select / Copy Partial Text...")
        chosen = menu.exec(event.globalPos())
        if chosen == act_cell:
            self._copy_cell()
        elif chosen == act_row:
            self._copy_rows()
        elif chosen == act_sel:
            self._open_selectable_text()


class _ExportWorker(QThread):
    """Background worker thread for non-blocking report generation."""

    def __init__(self, fn) -> None:
        super().__init__()
        self._fn = fn
        self.error: Exception | None = None

    def run(self) -> None:
        try:
            self._fn()
        except Exception as exc:
            self.error = exc


def start_export_async(parent: QWidget, label: str, work_fn, on_success) -> None:
    """Run work_fn in a background QThread with an animated progress dialog and zero loop.exec() blocking."""
    dlg = QDialog(parent)
    dlg.setWindowTitle("Generating Report")
    dlg.setWindowModality(Qt.WindowModality.WindowModal)
    dlg.setMinimumWidth(360)
    lay = QVBoxLayout(dlg)
    lay.setContentsMargins(18, 16, 18, 16)
    lay.setSpacing(10)
    lbl = QLabel(label)
    lbl.setWordWrap(True)
    bar = QProgressBar()
    bar.setRange(0, 0)  # Animated busy/indeterminate indicator
    bar.setTextVisible(False)
    lay.addWidget(lbl)
    lay.addWidget(bar)
    dlg.show()

    worker = _ExportWorker(work_fn)
    if not hasattr(parent, "_active_export_workers"):
        parent._active_export_workers = []  # type: ignore[attr-defined]
    parent._active_export_workers.append(worker)  # type: ignore[attr-defined]

    def _on_finished() -> None:
        dlg.close()
        dlg.deleteLater()
        if hasattr(parent, "_active_export_workers") and worker in parent._active_export_workers:  # type: ignore[attr-defined]
            parent._active_export_workers.remove(worker)  # type: ignore[attr-defined]
        worker.deleteLater()
        if worker.error is not None:
            QMessageBox.critical(parent, "Export Failed", str(worker.error))
            return
        on_success()

    worker.finished.connect(_on_finished)
    worker.start()


def _build_multi_section_pdf_reportlab(
    out_path: Path,
    report_title: str,
    subtitle: str,
    now_utc: str,
    kpis: list[tuple[str, Any]],
    extracted_sections: list[tuple[str, str, list[str], list[list[str]], int]],
    max_pdf_rows: int = 1500,
    full_section_keys: frozenset[str] = frozenset(),
    cover_details: tuple[str, ...] = (),
) -> None:
    """Build a fast, structured multi-section PDF with Page-1 clickable Index using ReportLab."""
    import html
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=landscape(A4),
        leftMargin=12 * mm,
        rightMargin=12 * mm,
        topMargin=12 * mm,
        bottomMargin=12 * mm,
    )
    avail_w = landscape(A4)[0] - 24 * mm
    styles = getSampleStyleSheet()
    h2_style = ParagraphStyle("LfsH2", parent=styles["Heading2"], fontSize=11.5, leading=14, textColor=colors.HexColor("#0f766e"), spaceBefore=10, spaceAfter=6, keepWithNext=True)
    cell_style = ParagraphStyle("LfsCell", parent=styles["Normal"], fontSize=7.5, leading=9.5, wordWrap="CJK")
    hdr_style = ParagraphStyle("LfsHdr", parent=cell_style, fontName="Helvetica-Bold", textColor=colors.white)
    toc_link_style = ParagraphStyle("LfsTocLink", parent=cell_style, fontSize=8.5, leading=11, textColor=colors.HexColor("#0f766e"), fontName="Helvetica-Bold")
    kpi_val_style = ParagraphStyle("LfsKpiVal", parent=styles["Normal"], fontSize=13, leading=16, alignment=1, fontName="Helvetica-Bold", textColor=colors.HexColor("#0d9488"))
    kpi_lbl_style = ParagraphStyle("LfsKpiLbl", parent=styles["Normal"], fontSize=7.5, leading=9, alignment=1, textColor=colors.HexColor("#475569"))

    story = reportlab_cover(
        report_title, *(cover_details or (subtitle, f"Generated: {now_utc}")), landscape=True
    )

    if kpis:
        kpi_row = [[Paragraph(html.escape(str(val)), kpi_val_style), Paragraph(html.escape(lbl.upper()), kpi_lbl_style)] for lbl, val in kpis]
        kpi_tbl = Table([kpi_row], colWidths=[avail_w / len(kpis)] * len(kpis))
        kpi_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f1f5f9")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(kpi_tbl)
        story.append(Spacer(1, 10))

    story.append(Paragraph("Table of Contents", h2_style))
    toc_data = [[Paragraph("#", hdr_style), Paragraph("Report Section", hdr_style), Paragraph("Records", hdr_style)]]
    for idx, (_k, title, _cols, _rows, total_rows) in enumerate(extracted_sections, start=1):
        toc_data.append([
            Paragraph(str(idx), cell_style),
            Paragraph(f'<a href="#sec_{idx}">{html.escape(title)}</a>', toc_link_style),
            Paragraph(f"{total_rows} records", cell_style),
        ])
    toc_tbl = Table(toc_data, colWidths=[avail_w * 0.08, avail_w * 0.68, avail_w * 0.24], repeatRows=1)
    toc_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), reportlab_table_stripes()),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(toc_tbl)
    story.append(PageBreak())

    for idx, (key, title, cols, rows, total_rows) in enumerate(extracted_sections, start=1):
        story.append(Paragraph(f'<a name="sec_{idx}"/>{idx}. {html.escape(title)} ({total_rows} records)', h2_style))
        if not cols:
            cols = ["Value"]
        tbl_data = [[Paragraph(html.escape(c), hdr_style) for c in cols]]
        shown_rows = rows if key in full_section_keys else rows[:max_pdf_rows]
        for r in shown_rows:
            tbl_data.append([Paragraph(html.escape(str(val)[:1000]), cell_style) for val in r])
        if total_rows > len(shown_rows):
            omitted = total_rows - len(shown_rows)
            label = "row" if omitted == 1 else "rows"
            tbl_data.append([Paragraph(f"<i>{omitted} {label} omitted.</i>", cell_style)] + [Paragraph("", cell_style)] * (len(cols) - 1))
        elif not shown_rows:
            tbl_data.append([Paragraph("No records in this section.", cell_style)] + [Paragraph("", cell_style)] * (len(cols) - 1))

        col_w = [avail_w / max(1, len(cols))] * len(cols)
        sec_tbl = Table(tbl_data, colWidths=col_w, repeatRows=1)
        sec_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), reportlab_table_stripes()),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(sec_tbl)
        story.append(Spacer(1, 10))

    doc.build(story, onFirstPage=draw_reportlab_watermark, onLaterPages=draw_reportlab_watermark)


def export_rows_dialog(parent: QWidget, columns: Sequence[str], rows: list[list[Any]], default_name: str) -> None:
    """Export table rows to PDF, CSV, or JSON with explicit format selection (Linux-safe)."""
    choices = ["PDF (.pdf)", "CSV (.csv)", "JSON (.json)"]
    choice, ok = QInputDialog.getItem(parent, "Export Forensic Data", "Select export format:", choices, 0, False)
    if not ok or not choice:
        return

    if choice.startswith("PDF"):
        fmt, ext = "PDF", "pdf"
    elif choice.startswith("JSON"):
        fmt, ext = "JSON", "json"
    else:
        fmt, ext = "CSV", "csv"

    stem = Path(default_name).stem or "export"
    default_dir = report_save_directory()
    suggested_path = str(default_dir / f"{stem}.{ext}")

    path_str, _ = QFileDialog.getSaveFileName(
        parent,
        f"Save {fmt} Export",
        suggested_path,
        f"{fmt} Files (*.{ext})",
    )
    if not path_str:
        return
    path = Path(path_str).expanduser().resolve()
    if path.suffix.lower() != f".{ext}":
        path = path.with_suffix(f".{ext}")
    path.parent.mkdir(parents=True, exist_ok=True)
    def _finish_rows_export() -> None:
        if not path.is_file() or path.stat().st_size == 0:
            QMessageBox.critical(parent, "Export Failed", f"Output file was not created at {path}")
            return
        ans = QMessageBox.question(
            parent,
            "Export Complete",
            f"Exported {len(rows)} rows as {fmt} to:\n{path}\n\nOpen the exported file now?",
        )
        if ans == QMessageBox.StandardButton.Yes:
            open_file_detached(path)

    try:
        if ext == "pdf":
            import html
            try:
                from reportlab.lib import colors
                from reportlab.lib.pagesizes import A4, landscape
                from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
                from reportlab.lib.units import mm
                from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

                def _build_pdf() -> None:
                    doc = SimpleDocTemplate(
                        str(path),
                        pagesize=landscape(A4),
                        leftMargin=12 * mm,
                        rightMargin=12 * mm,
                        topMargin=14 * mm,
                        bottomMargin=14 * mm,
                    )
                    styles = getSampleStyleSheet()
                    cell_s = ParagraphStyle("ExpCell", parent=styles["Normal"], fontSize=7.5, leading=9.5)
                    hdr_s = ParagraphStyle("ExpHdr", parent=cell_s, fontName="Helvetica-Bold", textColor=colors.white)
                    story = reportlab_cover(path.stem.replace("_", " "), landscape=True)
                    tbl_data = [[Paragraph(html.escape(str(c)), hdr_s) for c in columns]]
                    for r in rows[:500]:
                        tbl_data.append([Paragraph(html.escape(str(v)[:200]), cell_s) for v in r])
                    avail_w = landscape(A4)[0] - 24 * mm
                    col_w = [avail_w / max(1, len(columns))] * len(columns)
                    tbl = Table(tbl_data, colWidths=col_w, repeatRows=1)
                    tbl.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f766e")),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), reportlab_table_stripes()),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]))
                    story.append(tbl)
                    doc.build(story, onFirstPage=draw_reportlab_watermark, onLaterPages=draw_reportlab_watermark)

                start_export_async(parent, "Generating PDF export...", _build_pdf, _finish_rows_export)
                return
            except ImportError:
                hdr_cells = "".join(f"<th>{html.escape(str(c))}</th>" for c in columns)
                body_rows = "".join(
                    "<tr>" + "".join(f"<td>{html.escape(str(v)[:200])}</td>" for v in r) + "</tr>"
                    for r in rows[:250]
                )
                html_doc = (
                    f"<html><head><style>"
                    f"body{{font-family:sans-serif;font-size:9pt;}}"
                    f"h2{{color:#0f766e;}}"
                    f"table{{border-collapse:collapse;width:100%;}}"
                    f"th{{background:#0f766e;color:#fff;padding:5px;border:1px solid #cbd5e1;text-align:left;}}"
                    f"td{{padding:4px;border:1px solid #cbd5e1;}}"
                    f"</style></head><body>"
                    f"{report_cover_html(path.stem.replace('_', ' '), landscape=True, pdf=True)}"
                    f"<table><tr>{hdr_cells}</tr>{body_rows}</table></body></html>"
                )
                write_branded_qt_pdf(html_doc, path, landscape=True)
                _finish_rows_export()
        elif ext == "json":
            def _write_json() -> None:
                records = [dict(zip(columns, r)) for r in rows]
                path.write_text(json.dumps(records, indent=2, default=str), encoding="utf-8")

            start_export_async(parent, "Writing JSON export...", _write_json, _finish_rows_export)
        else:
            def _write_csv() -> None:
                with open(path, "w", newline="", encoding="utf-8") as fh:
                    writer = csv.writer(fh)
                    writer.writerow(columns)
                    writer.writerows(rows)

            start_export_async(parent, "Writing CSV export...", _write_csv, _finish_rows_export)
    except Exception as exc:
        QMessageBox.critical(parent, "Export Failed", str(exc))


def prompt_case_details_dialog(parent: QWidget, db=None, case_id: str | None = None) -> dict[str, str] | None:
    """Prompt investigator to confirm/enter basic Case & Investigator metadata before generating a report."""
    case_rec = db.get_case(case_id) if (db is not None and case_id) else None
    saved_ref = db.get_setting(f"report_case_ref:{case_id}") if case_rec else ""

    dlg = QDialog(parent)
    dlg.setWindowTitle("Case & Investigator Details")
    dlg.resize(480, 320)
    v = QVBoxLayout(dlg)
    v.addWidget(QLabel("Confirm or update Case details to include in the report:"))

    form = QFormLayout()
    ed_ref = QLineEdit(saved_ref or (case_rec["case_id"] if case_rec else "CASE-001"))
    ed_title = QLineEdit(case_rec["title"] if case_rec else "Linux Investigation")
    ed_type = QLineEdit(case_rec.get("investigation_type", "") if case_rec else "Incident Response / Forensic Examination")
    ed_inv = QLineEdit(case_rec.get("investigator_name", "") if case_rec else "Lead Investigator")
    ed_org = QLineEdit(case_rec.get("investigator_org", "") if case_rec else "")
    ed_desc = QLineEdit(case_rec.get("description", "") if case_rec else "")
    ed_org.setPlaceholderText("e.g. Digital Forensics Lab / Agency")
    ed_desc.setPlaceholderText("Brief scope or incident description...")

    form.addRow("Case ID / Ref:", ed_ref)
    form.addRow("Case Title:", ed_title)
    form.addRow("Investigation Type:", ed_type)
    form.addRow("Investigator Name:", ed_inv)
    form.addRow("Organization:", ed_org)
    form.addRow("Scope / Description:", ed_desc)
    v.addLayout(form)

    btns = QHBoxLayout()
    btns.addStretch()
    btn_cancel = QPushButton("Cancel")
    btn_cancel.clicked.connect(dlg.reject)
    btn_ok = QPushButton("Continue")
    btn_ok.setObjectName("PrimaryButton")
    btn_ok.clicked.connect(dlg.accept)
    btns.addWidget(btn_cancel)
    btns.addWidget(btn_ok)
    v.addLayout(btns)

    if not dlg.exec():
        return None

    details = {
        "case_ref": ed_ref.text().strip() or (case_id or "CASE-001"),
        "title": ed_title.text().strip() or "Linux Investigation",
        "investigation_type": ed_type.text().strip(),
        "investigator_name": ed_inv.text().strip() or "Lead Investigator",
        "investigator_org": ed_org.text().strip(),
        "description": ed_desc.text().strip(),
    }
    if case_rec:
        db.set_setting(f"report_case_ref:{case_id}", details["case_ref"])
        db.update_case(
            case_id,
            title=details["title"],
            investigation_type=details["investigation_type"],
            investigator_name=details["investigator_name"],
            investigator_org=details["investigator_org"],
            description=details["description"],
        )
    return details


def export_multi_section_report(
    parent: QWidget,
    report_title: str,
    subtitle: str,
    kpis: list[tuple[str, Any]],
    sections: list[tuple[str, str, ForensicTable]],
    default_stem: str,
    *,
    full_rows: dict[str, list[list[str]]] | None = None,
) -> None:
    """Show case-info + section-checkbox dialog and export PDF/HTML/JSON/CSV with Page-1 clickable Index."""
    import html
    from datetime import datetime, timezone

    ctx = getattr(parent, "ctx", None)
    db = getattr(ctx, "db", None) if ctx is not None else None
    case_id = getattr(ctx, "current_case_id", None) if ctx is not None else None
    case_rec = db.get_case(case_id) if (db is not None and case_id) else None
    saved_ref = db.get_setting(f"report_case_ref:{case_id}") if case_rec else ""

    dlg = QDialog(parent)
    dlg.setWindowTitle(f"Export {report_title}")
    dlg.resize(500, 480)
    v = QVBoxLayout(dlg)

    gb_case = QGroupBox("Case & Investigator Details")
    cform = QFormLayout(gb_case)
    ed_ref = QLineEdit(saved_ref or (case_rec["case_id"] if case_rec else "CASE-001"))
    ed_title = QLineEdit(case_rec["title"] if case_rec else "Linux Investigation")
    ed_inv = QLineEdit(case_rec.get("investigator_name", "") if case_rec else "Lead Investigator")
    ed_org = QLineEdit(case_rec.get("investigator_org", "") if case_rec else "")
    ed_org.setPlaceholderText("Optional organization / agency...")
    cform.addRow("Case ID / Ref:", ed_ref)
    cform.addRow("Case Title:", ed_title)
    cform.addRow("Investigator:", ed_inv)
    cform.addRow("Organization:", ed_org)
    v.addWidget(gb_case)

    v.addWidget(QLabel("Select sections to include in the report:"))

    chk_all = QCheckBox("Select All Sections")
    chk_all.setEnabled(bool(sections))
    v.addWidget(chk_all)

    chks: list[tuple[str, str, ForensicTable, QCheckBox]] = []
    for key, title, tbl in sections:
        total = len(full_rows[key]) if full_rows is not None and key in full_rows else tbl.rowCount()
        c = QCheckBox(f"{title} ({total} rows)")
        c.setChecked(True)
        chks.append((key, title, tbl, c))
        v.addWidget(c)

    def _sync_select_all() -> None:
        count = sum(c.isChecked() for _, _, _, c in chks)
        partial = 0 < count < len(chks)
        chk_all.setTristate(partial)
        if partial:
            chk_all.setCheckState(Qt.CheckState.PartiallyChecked)
        else:
            chk_all.setChecked(count > 0)

    def _toggle_all(checked: bool) -> None:
        for _, _, _, c in chks:
            c.setChecked(checked)

    for _, _, _, c in chks:
        c.toggled.connect(_sync_select_all)
    chk_all.clicked.connect(_toggle_all)
    _sync_select_all()

    fmt_row = QHBoxLayout()
    fmt_row.addWidget(QLabel("Export Format:"))
    cmb_fmt = QComboBox()
    cmb_fmt.addItems(["PDF (.pdf)", "HTML (.html)", "JSON (.json)", "CSV (.csv)"])
    fmt_row.addWidget(cmb_fmt, 1)
    v.addLayout(fmt_row)

    btns = QHBoxLayout()
    btns.addStretch()
    btn_cancel = QPushButton("Cancel")
    btn_cancel.clicked.connect(dlg.reject)
    btn_ok = QPushButton("Export Report")
    btn_ok.setObjectName("PrimaryButton")
    btn_ok.clicked.connect(dlg.accept)
    btns.addWidget(btn_cancel)
    btns.addWidget(btn_ok)
    v.addLayout(btns)

    if not dlg.exec():
        return

    c_ref = ed_ref.text().strip() or (case_id or "CASE-001")
    c_title = ed_title.text().strip() or "Linux Investigation"
    c_inv = ed_inv.text().strip() or "Lead Investigator"
    c_org = ed_org.text().strip()
    if case_rec:
        db.set_setting(f"report_case_ref:{case_id}", c_ref)
        db.update_case(case_id, title=c_title, investigator_name=c_inv, investigator_org=c_org)
    inv_str = f"{c_inv} ({c_org})" if c_org else c_inv
    scan_summary = subtitle
    subtitle = f"Case: {c_ref} — {c_title} | Investigator: {inv_str} | {subtitle}"

    chosen = [(k, t, tbl) for k, t, tbl, c in chks if c.isChecked()]
    if not chosen:
        QMessageBox.warning(parent, "No Sections", "Select at least one section to export.")
        return

    fmt_txt = cmb_fmt.currentText()
    ext = "pdf" if "PDF" in fmt_txt else ("html" if "HTML" in fmt_txt else ("json" if "JSON" in fmt_txt else "csv"))
    default_dir = report_save_directory()
    suggested = str(default_dir / f"{default_stem}.{ext}")

    path_str, _ = QFileDialog.getSaveFileName(parent, f"Save {ext.upper()} Report", suggested, f"{ext.upper()} Files (*.{ext})")
    if not path_str:
        return
    out_path = Path(path_str).expanduser().resolve()
    if out_path.suffix.lower() != f".{ext}":
        out_path = out_path.with_suffix(f".{ext}")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    # Extract table data on the GUI thread first (fast) so background thread never touches Qt widgets
    extracted_sections: list[tuple[str, str, list[str], list[list[str]], int]] = []
    max_extract = 1500 if ext == "pdf" else None
    for key, title, tbl in chosen:
        cols = [tbl.horizontalHeaderItem(c).text() if tbl.horizontalHeaderItem(c) else f"Col {c}" for c in range(tbl.columnCount())]
        if full_rows is not None and key in full_rows:
            extracted_sections.append((key, title, cols, full_rows[key], len(full_rows[key])))
            continue
        total_rows = tbl.rowCount()
        limit = min(total_rows, max_extract) if max_extract is not None else total_rows
        sec_rows: list[list[str]] = []
        for r in range(limit):
            sec_rows.append([tbl.item(r, c).text() if tbl.item(r, c) else "" for c in range(tbl.columnCount())])
            if r % 500 == 499:
                QApplication.processEvents()
        extracted_sections.append((key, title, cols, sec_rows, total_rows))

    def _finish_multi_export() -> None:
        if not out_path.is_file() or out_path.stat().st_size == 0:
            QMessageBox.critical(parent, "Export Failed", f"Output file was not created at {out_path}")
            return
        if QMessageBox.question(parent, "Report Exported", f"Saved {ext.upper()} report to:\n{out_path}\n\nOpen now?") == QMessageBox.StandardButton.Yes:
            open_file_detached(out_path)

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cover_details = (f"Case {c_ref}  |  {c_title}", f"Investigator: {inv_str}  |  Generated: {now_utc}", scan_summary)
    try:
        if ext == "pdf":
            try:
                import reportlab  # noqa: F401
                start_export_async(
                    parent,
                    f"Generating {report_title} (PDF)...",
                    lambda: _build_multi_section_pdf_reportlab(
                        out_path, report_title, subtitle, now_utc, kpis, extracted_sections,
                        full_section_keys=frozenset(full_rows or ()), cover_details=cover_details,
                    ),
                    _finish_multi_export,
                )
                return
            except ImportError:
                # Cap the Qt fallback at 250 rows per section.
                kpi_w = max(10, 100 // max(1, len(kpis)))
                kpi_cells = "".join(
                    f"<td class='kpi' style='width:{kpi_w}%;'><div class='kv'>{html.escape(str(val))}</div><div class='kl'>{html.escape(lbl)}</div></td>"
                    for lbl, val in kpis
                )
                toc_rows = []
                sec_blocks = []
                for idx, (key, title, cols, sec_rows, total_rows) in enumerate(extracted_sections, start=1):
                    anchor = f"sec_{idx}"
                    toc_rows.append(
                        f"<tr><td>{idx}</td>"
                        f"<td><a href='#{anchor}' style='color:#0f766e;font-weight:bold;text-decoration:none;'>{html.escape(title)}</a></td>"
                        f"<td>{total_rows} records</td></tr>"
                    )
                    hdr_html = "".join(f"<th>{html.escape(c)}</th>" for c in cols)
                    rows_html = []
                    shown_rows = sec_rows if full_rows is not None and key in full_rows else sec_rows[:250]
                    for r_idx, row_vals in enumerate(shown_rows):
                        cls = "even" if r_idx % 2 == 0 else "odd"
                        cells = "".join(f"<td>{html.escape(v[:500])}</td>" for v in row_vals)
                        rows_html.append(f"<tr class='{cls}'>{cells}</tr>")
                    if total_rows > len(shown_rows):
                        omitted = total_rows - len(shown_rows)
                        label = "row" if omitted == 1 else "rows"
                        rows_html.append(f"<tr><td colspan='{len(cols)}'><i>{omitted} {label} omitted.</i></td></tr>")
                    if not rows_html:
                        rows_html.append(f"<tr><td colspan='{len(cols)}'>No records in this section.</td></tr>")
                    sec_blocks.append(
                        f"<h2 id='{anchor}'><a name='{anchor}'></a>{idx}. {html.escape(title)} ({total_rows} records)</h2>"
                        f"<table class='data'><tr>{hdr_html}</tr>{''.join(rows_html)}</table>"
                    )
                full_html = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><style>
                  body {{ font-family: sans-serif; color: #0f172a; font-size: 9pt; margin: 0; }}
                  table.kpis {{ width: 100%; border-collapse: separate; border-spacing: 6px; margin: 10px 0; }}
                  td.kpi {{ background: #f1f5f9; border: 1px solid #cbd5e1; padding: 8px; text-align: center; }}
                  .kv {{ font-size: 14pt; font-weight: bold; color: #0d9488; }}
                  .kl {{ font-size: 7.5pt; color: #475569; text-transform: uppercase; }}
                  h2 {{ color: #0f766e; font-size: 11.5pt; border-bottom: 1.5px solid #cbd5e1; padding-bottom: 3px; margin-top: 14px; }}
                  table.toc {{ width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 9pt; }}
                  table.toc th {{ background: #1e293b; color: #ffffff; padding: 6px 8px; text-align: left; }}
                  table.toc td {{ padding: 6px 8px; border: 1px solid #cbd5e1; }}
                  table.data {{ width: 100%; border-collapse: collapse; margin-bottom: 10px; font-size: 7.8pt; }}
                  table.data th {{ background: #1e293b; color: #ffffff; padding: 5px 6px; text-align: left; border: 1px solid #334155; }}
                  table.data td {{ padding: 4px 6px; border: 1px solid #cbd5e1; vertical-align: top; }}
                  tr.odd td {{ background-color: rgba(241, 245, 249, 0.48); }}
                </style></head><body>
                {report_cover_html(report_title, *cover_details, landscape=True, pdf=True)}
                <table class='kpis' width='100%'><tr>{kpi_cells}</tr></table>
                <h2>Table of Contents</h2><table class='toc' width='100%'><tr><th>#</th><th>Report Section</th><th>Records</th></tr>{''.join(toc_rows)}</table>
                {''.join(sec_blocks).replace("id='sec_1'", "id='sec_1' style='page-break-before: always'", 1)}</body></html>"""
                QApplication.processEvents()
                write_branded_qt_pdf(full_html, out_path, landscape=True)
                _finish_multi_export()
        elif ext == "html":
            def _write_html() -> None:
                kpi_w = max(10, 100 // max(1, len(kpis)))
                kpi_cells = "".join(
                    f"<td class='kpi' style='width:{kpi_w}%;'><div class='kv'>{html.escape(str(val))}</div><div class='kl'>{html.escape(lbl)}</div></td>"
                    for lbl, val in kpis
                )
                toc_rows = []
                sec_blocks = []
                for idx, (_k, title, cols, sec_rows, total_rows) in enumerate(extracted_sections, start=1):
                    anchor = f"sec_{idx}"
                    toc_rows.append(
                        f"<tr><td>{idx}</td>"
                        f"<td><a href='#{anchor}' style='color:#0f766e;font-weight:bold;text-decoration:none;'>{html.escape(title)}</a></td>"
                        f"<td>{total_rows} records</td></tr>"
                    )
                    hdr_html = "".join(f"<th>{html.escape(c)}</th>" for c in cols)
                    rows_html = [
                        f"<tr class='{'even' if r_idx % 2 == 0 else 'odd'}'>" + "".join(f"<td>{html.escape(v[:2000])}</td>" for v in row_vals) + "</tr>"
                        for r_idx, row_vals in enumerate(sec_rows)
                    ] or [f"<tr><td colspan='{len(cols)}'>No records in this section.</td></tr>"]
                    sec_blocks.append(
                        f"<h2 id='{anchor}'><a name='{anchor}'></a>{idx}. {html.escape(title)} ({total_rows} records)</h2>"
                        f"<table class='data'><tr>{hdr_html}</tr>{''.join(rows_html)}</table>"
                    )
                full_html = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><style>
                  body {{ font-family: 'Segoe UI', Arial, sans-serif; color: #0f172a; font-size: 9pt; margin: 16px; }}
                  table.kpis {{ width: 100%; border-collapse: separate; border-spacing: 6px; margin: 10px 0; }}
                  td.kpi {{ background: #f1f5f9; border: 1px solid #cbd5e1; padding: 8px; text-align: center; }}
                  .kv {{ font-size: 14pt; font-weight: bold; color: #0d9488; }}
                  .kl {{ font-size: 7.5pt; color: #475569; text-transform: uppercase; }}
                  h2 {{ color: #0f766e; font-size: 11.5pt; border-bottom: 1.5px solid #cbd5e1; padding-bottom: 3px; margin-top: 14px; }}
                  table.toc {{ width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 9pt; }}
                  table.toc th {{ background: #1e293b; color: #ffffff; padding: 6px 8px; text-align: left; }}
                  table.toc td {{ padding: 6px 8px; border: 1px solid #cbd5e1; }}
                  table.data {{ width: 100%; border-collapse: collapse; margin-bottom: 10px; font-size: 8pt; }}
                  table.data th {{ background: #1e293b; color: #ffffff; padding: 5px 6px; text-align: left; border: 1px solid #334155; }}
                  table.data td {{ padding: 4px 6px; border: 1px solid #cbd5e1; vertical-align: top; }}
                  tr.odd td {{ background-color: rgba(241, 245, 249, 0.48); }}
                  @page {{ size: A4 landscape; margin: 15mm; }}
                  @media print {{ #sec_1 {{ break-before: page; }} }}
                  {REPORT_BRANDING_CSS}
                </style></head><body>
                {report_watermark_html()}
                {report_cover_html(report_title, *cover_details, landscape=True)}
                <table class='kpis'><tr>{kpi_cells}</tr></table>
                <h2>Table of Contents</h2>
                <table class='toc'><tr><th style='width:8%;'>#</th><th style='width:68%;'>Report Section</th><th style='width:24%;'>Records</th></tr>{''.join(toc_rows)}</table>
                {''.join(sec_blocks)}</body></html>"""
                out_path.write_text(full_html, encoding="utf-8")

            start_export_async(parent, f"Generating {report_title} (HTML)...", _write_html, _finish_multi_export)
        elif ext == "json":
            def _write_json() -> None:
                bundle = {
                    key: [dict(zip(cols, row_vals)) for row_vals in sec_rows]
                    for key, _title, cols, sec_rows, _total in extracted_sections
                }
                out_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

            start_export_async(parent, f"Generating {report_title} (JSON)...", _write_json, _finish_multi_export)
        else:
            def _write_csv() -> None:
                with open(out_path, "w", newline="", encoding="utf-8") as fh:
                    w = csv.writer(fh)
                    for _k, title, cols, sec_rows, _total in extracted_sections:
                        w.writerow([f"=== {title} ==="])
                        w.writerow(cols)
                        w.writerows(sec_rows)
                        w.writerow([])

            start_export_async(parent, f"Generating {report_title} (CSV)...", _write_csv, _finish_multi_export)
    except Exception as exc:
        QMessageBox.critical(parent, "Export Failed", str(exc))


class BarChartWidget(CardFrame):
    """Lightweight QPainter horizontal bar chart for forensic distributions."""

    def __init__(self, title: str = "Distribution", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._title = title
        self._items: list[tuple[str, int]] = []
        self.setMinimumHeight(170)

    def set_data(self, counts: dict[str, int], max_bars: int = 8) -> None:
        self._items = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:max_bars]
        self.update()

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = self.width()
        h = self.height()

        pal = self.palette()
        text_primary = pal.color(pal.ColorRole.WindowText)
        text_muted = pal.color(pal.ColorRole.PlaceholderText)
        accent = QColor("#3b82f6")

        painter.setPen(text_primary)
        font = painter.font()
        font.setBold(True)
        painter.setFont(font)
        painter.drawText(14, 22, self._title)

        font.setBold(False)
        painter.setFont(font)
        if not self._items:
            painter.setPen(text_muted)
            painter.drawText(14, 50, "No data available yet.")
            return

        max_val = max(v for _, v in self._items) or 1
        y = 36
        bar_h = max(14, min(22, (h - 46) // max(1, len(self._items)) - 4))
        label_w = 150
        bar_area_w = max(60, w - label_w - 80)

        for label, val in self._items:
            painter.setPen(text_primary)
            painter.drawText(14, y + bar_h - 3, label[:20])
            bw = max(4, int((val / max_val) * bar_area_w))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(accent)
            painter.drawRoundedRect(label_w, y, bw, bar_h - 2, 3, 3)
            painter.setPen(text_primary)
            painter.drawText(label_w + bw + 8, y + bar_h - 3, str(val))
            y += bar_h + 4


class PreviewPanel(CardFrame):
    """Interactive image/PDF/text preview panel with Zoom In/Out, Fit, 100%, and Full View dialog."""

    def __init__(self, placeholder: str = "Select a file to preview.", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._pixmap: QPixmap | None = None
        self._zoom: float = 1.0
        self._fit_mode: bool = True
        self._text_pt: int = 10
        self._current_text: str = ""
        self._current_title: str = ""

        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(6)

        self.lbl_title = QLabel(placeholder)
        self.lbl_title.setWordWrap(True)
        self.lbl_title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lbl_title.setStyleSheet("font-weight: 600;")
        lay.addWidget(self.lbl_title)

        bar = QHBoxLayout()
        bar.setSpacing(4)
        self.btn_zout = QPushButton("-")
        self.btn_zout.setFixedWidth(34)
        self.btn_zout.setStyleSheet("padding: 4px 0px; font-size: 15px; font-weight: 700;")
        self.btn_zout.setToolTip("Zoom Out")
        self.btn_zout.clicked.connect(self.zoom_out)
        self.btn_zin = QPushButton("+")
        self.btn_zin.setFixedWidth(34)
        self.btn_zin.setStyleSheet("padding: 4px 0px; font-size: 15px; font-weight: 700;")
        self.btn_zin.setToolTip("Zoom In")
        self.btn_zin.clicked.connect(self.zoom_in)
        self.btn_fit = QPushButton("Fit")
        self.btn_fit.clicked.connect(self.zoom_fit)
        self.btn_actual = QPushButton("100%")
        self.btn_actual.clicked.connect(self.zoom_actual)
        self.lbl_zoom = QLabel("Fit")
        self.lbl_zoom.setObjectName("PageSubtitle")
        self.btn_full = QPushButton("Full View")
        self.btn_full.clicked.connect(self.open_full_view)
        for w in (self.btn_zout, self.btn_zin, self.btn_fit, self.btn_actual, self.lbl_zoom):
            bar.addWidget(w)
        bar.addStretch()
        bar.addWidget(self.btn_full)
        lay.addLayout(bar)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.lbl_img = QLabel(placeholder)
        self.lbl_img.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.scroll.setWidget(self.lbl_img)
        lay.addWidget(self.scroll, 1)

        self.txt_view = QTextEdit()
        self.txt_view.setReadOnly(True)
        self.txt_view.setVisible(False)
        lay.addWidget(self.txt_view, 1)

        self.footer_layout = QHBoxLayout()
        lay.addLayout(self.footer_layout)

    def set_image(self, title: str, path: Path) -> bool:
        self._current_title = title
        self.lbl_title.setText(title)
        pix = QPixmap(str(path)) if path.is_file() else QPixmap()
        if pix.isNull():
            self.set_text(title, f"Cannot render image preview for {path.name}.")
            return False
        self._pixmap = pix
        self._current_text = ""
        self._fit_mode = True
        self._zoom = 1.0
        self.txt_view.setVisible(False)
        self.scroll.setVisible(True)
        self._render_image()
        return True

    def set_text(self, title: str, text: str) -> None:
        self._current_title = title
        self._pixmap = None
        self._current_text = text
        self.lbl_title.setText(title)
        self.scroll.setVisible(False)
        self.txt_view.setVisible(True)
        self.txt_view.setPlainText(text)
        f = self.txt_view.font()
        f.setPointSize(self._text_pt)
        self.txt_view.setFont(f)
        self.lbl_zoom.setText(f"{self._text_pt}pt")

    def zoom_in(self) -> None:
        if self._pixmap is not None:
            if self._fit_mode:
                self._zoom = self._current_fit_scale()
                self._fit_mode = False
            self._zoom = min(5.0, self._zoom * 1.25)
            self._render_image()
        elif self.txt_view.isVisible():
            self._text_pt = min(28, self._text_pt + 2)
            self.set_text(self._current_title, self._current_text)

    def zoom_out(self) -> None:
        if self._pixmap is not None:
            if self._fit_mode:
                self._zoom = self._current_fit_scale()
                self._fit_mode = False
            self._zoom = max(0.15, self._zoom / 1.25)
            self._render_image()
        elif self.txt_view.isVisible():
            self._text_pt = max(7, self._text_pt - 2)
            self.set_text(self._current_title, self._current_text)

    def zoom_fit(self) -> None:
        if self._pixmap is not None:
            self._fit_mode = True
            self._render_image()

    def zoom_actual(self) -> None:
        if self._pixmap is not None:
            self._fit_mode = False
            self._zoom = 1.0
            self._render_image()

    def _current_fit_scale(self) -> float:
        if self._pixmap is None or self._pixmap.isNull():
            return 1.0
        vp = self.scroll.viewport().size()
        vw = max(120, vp.width() - 12)
        vh = max(120, vp.height() - 12)
        return min(vw / max(1, self._pixmap.width()), vh / max(1, self._pixmap.height()), 1.0)

    def _render_image(self) -> None:
        if self._pixmap is None or self._pixmap.isNull():
            return
        if self._fit_mode:
            vp = self.scroll.viewport().size()
            vw = max(160, vp.width() - 12)
            vh = max(160, vp.height() - 12)
            scaled = self._pixmap.scaled(vw, vh, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
            self.lbl_img.setPixmap(scaled)
            pct = int(round((scaled.width() / max(1, self._pixmap.width())) * 100))
            self.lbl_zoom.setText(f"Fit ({pct}%)")
        else:
            w = max(16, int(self._pixmap.width() * self._zoom))
            h = max(16, int(self._pixmap.height() * self._zoom))
            scaled = self._pixmap.scaled(w, h, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
            self.lbl_img.setPixmap(scaled)
            self.lbl_zoom.setText(f"{int(round(self._zoom * 100))}%")

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if self._pixmap is not None and self._fit_mode:
            self._render_image()

    def open_full_view(self) -> None:
        if self._pixmap is None and not self._current_text:
            return
        dlg = QDialog(self)
        dlg.setWindowTitle(self._current_title or "Preview")
        dlg.resize(980, 720)
        v = QVBoxLayout(dlg)
        pv = PreviewPanel(parent=dlg)
        if self._pixmap is not None:
            pv._pixmap = self._pixmap
            pv._current_title = self._current_title
            pv.lbl_title.setText(f"{self._current_title}  ({self._pixmap.width()}×{self._pixmap.height()} px)")
            pv.btn_full.setVisible(False)
            pv.txt_view.setVisible(False)
            pv.scroll.setVisible(True)
            pv._fit_mode = True
            pv._render_image()
        else:
            pv.btn_full.setVisible(False)
            pv.set_text(self._current_title, self._current_text)
        v.addWidget(pv)
        dlg.exec()
