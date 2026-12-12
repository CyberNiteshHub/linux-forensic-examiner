"""Module 16: Forensic Report Generator — GUI Page."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTextBrowser,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.app_context import AppContext
from modules.reporting.bundle_service import BundleMergeRequired, export_forensic_bundle_zip, import_forensic_bundle_zip
from modules.reporting.report_data import MODULE_TITLES
from modules.reporting.report_service import collect_report_data, export_report, generate_html_report
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader, open_file_detached, prompt_case_details_dialog, start_export_async
from ui.components.desktop_files import report_save_directory


class ReportPage(QWidget):
    """Generate and preview PDF, HTML, CSV, and JSON forensic investigation reports."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._build_ui()
        self.ctx.case_changed.connect(lambda _: self.refresh())
        self.ctx.data_updated.connect(lambda _: self.refresh())
        self.refresh()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(
            PageHeader(
                "Report Generator",
                "Choose which modules to include in one report. PDF and HTML include saved scan details, findings, and timeline events.",
                badge_text="SHA-256 Report Integrity",
                badge_type="success",
            )
        )

        ctrl = CardFrame()
        cl = QVBoxLayout(ctrl)
        cl.setContentsMargins(14, 10, 14, 10)

        r1 = QHBoxLayout()
        self.cmb_fmt = QComboBox()
        self.cmb_fmt.addItems(["PDF", "HTML", "JSON", "CSV"])
        btn_prev = QPushButton("Preview Report")
        btn_prev.clicked.connect(self._preview)
        btn_gen = QPushButton("Export Report")
        btn_gen.setObjectName("PrimaryButton")
        btn_gen.clicked.connect(self._generate)
        btn_zip_exp = QPushButton("Export Portable Bundle (.zip)")
        btn_zip_exp.clicked.connect(self._export_bundle)
        btn_zip_imp = QPushButton("Open / Import Bundle (.zip)")
        btn_zip_imp.clicked.connect(self._import_bundle)
        r1.addWidget(QLabel("Format:"))
        r1.addWidget(self.cmb_fmt)
        r1.addWidget(btn_prev)
        r1.addWidget(btn_gen)
        r1.addWidget(btn_zip_exp)
        r1.addWidget(btn_zip_imp)
        r1.addStretch()
        cl.addLayout(r1)

        self.ed_conclusion = QTextEdit()
        self.ed_conclusion.setPlaceholderText("Enter investigator conclusion / analyst summary for the report...")
        self.ed_conclusion.setMaximumHeight(65)
        cl.addWidget(self.ed_conclusion)

        cl.addWidget(QLabel("Modules to include"))
        mod_grid = QGridLayout()
        self._mod_checks: dict[str, QCheckBox] = {}
        for idx, (m, title) in enumerate(MODULE_TITLES.items()):
            chk = QCheckBox(title.replace("&", "&&"))
            chk.setChecked(True)
            self._mod_checks[m] = chk
            mod_grid.addWidget(chk, idx // 5, idx % 5)
        cl.addLayout(mod_grid)
        layout.addWidget(ctrl)

        self.preview = QTextBrowser()
        layout.addWidget(self.preview, 2)

        history = QLabel("Report History")
        history.setToolTip("Double-click a report to open it.")
        history_row = QHBoxLayout()
        history_row.addWidget(history)
        history_row.addStretch()
        self.chk_all_history = QCheckBox("Show reports from previous sessions")
        self.chk_all_history.toggled.connect(self.refresh)
        history_row.addWidget(self.chk_all_history)
        layout.addLayout(history_row)
        self.tbl_reports = ForensicTable(["ID", "Title", "Format", "Output Path", "Report SHA-256", "Generated (UTC)"])
        self.tbl_reports.setToolTip("Double-click a report to open it.")
        self.tbl_reports.setMaximumHeight(160)
        self.tbl_reports.cellDoubleClicked.connect(self._open_history_report)
        layout.addWidget(self.tbl_reports, 1)

    def _selected_modules(self) -> list[str]:
        return [m for m, chk in self._mod_checks.items() if chk.isChecked()]

    def _preview(self) -> None:
        if not self.ctx.current_case_id:
            QMessageBox.warning(self, "No Active Case", "Select an active case first.")
            return
        data = collect_report_data(
            self.ctx.db,
            self.ctx.current_case_id,
            self.ctx.tool_statuses,
            self.ctx.system_info,
            selected_modules=self._selected_modules(),
            analyst_conclusion=self.ed_conclusion.toPlainText().strip(),
        )
        tmp = self.ctx.config.reports_dir / f"preview_{self.ctx.current_case_id}.html"
        generate_html_report(data, tmp, preview=True)
        self.preview.setHtml(tmp.read_text(encoding="utf-8"))

    def _generate(self) -> None:
        if not self.ctx.current_case_id:
            QMessageBox.warning(self, "No Active Case", "Select an active case first.")
            return
        if prompt_case_details_dialog(self, self.ctx.db, self.ctx.current_case_id) is None:
            return
        fmt = self.cmb_fmt.currentText()
        ext = fmt.lower()
        default_dir = report_save_directory(self.ctx.config.reports_dir)
        default_file = str(default_dir / f"{self.ctx.current_case_id}_report.{ext}")
        path_str, _ = QFileDialog.getSaveFileName(self, f"Save {fmt} Report", default_file, f"{fmt} (*.{ext})")
        if not path_str:
            return
        target_path = Path(path_str)
        mods = self._selected_modules()
        conclusion = self.ed_conclusion.toPlainText().strip()
        case_id = self.ctx.current_case_id
        result_box: dict[str, object] = {}

        def _work() -> None:
            out, sha = export_report(
                self.ctx.db,
                case_id,
                fmt,
                target_path,
                self.ctx.tool_statuses,
                self.ctx.system_info,
                selected_modules=mods,
                conclusion=conclusion,
            )
            result_box["out"] = out
            result_box["sha"] = sha

        def _done() -> None:
            self.refresh()
            out = result_box["out"]
            sha = result_box["sha"]
            if QMessageBox.question(
                self,
                "Report Generated",
                f"Saved {fmt} report:\n{out}\n\nReport SHA-256:\n{sha}\n\nOpen now?",
            ) == QMessageBox.StandardButton.Yes:
                open_file_detached(Path(str(out)))

        start_export_async(self, f"Generating {fmt} Investigation Report...", _work, _done)

    def _export_bundle(self) -> None:
        if not self.ctx.current_case_id:
            QMessageBox.warning(self, "No Active Case", "Select an active case first.")
            return
        if prompt_case_details_dialog(self, self.ctx.db, self.ctx.current_case_id) is None:
            return
        default_dir = report_save_directory(self.ctx.config.reports_dir)
        default_zip = str(default_dir / f"{self.ctx.current_case_id}_bundle.zip")
        path_str, _ = QFileDialog.getSaveFileName(self, "Save Portable Forensic Bundle (.zip)", default_zip, "ZIP (*.zip)")
        if not path_str:
            return
        target_zip = Path(path_str)
        mods = self._selected_modules()
        conclusion = self.ed_conclusion.toPlainText().strip()
        result_box: dict[str, object] = {}

        def _work() -> None:
            out, sha = export_forensic_bundle_zip(
                self.ctx,
                target_zip,
                selected_modules=mods,
                conclusion=conclusion,
            )
            result_box["out"] = out
            result_box["sha"] = sha

        def _done() -> None:
            self.refresh()
            out = result_box["out"]
            sha = result_box["sha"]
            if QMessageBox.question(
                self,
                "Bundle Exported",
                f"Portable forensic bundle saved:\n{out}\n\nSHA-256:\n{sha}\n\nOpen now?",
            ) == QMessageBox.StandardButton.Yes:
                open_file_detached(Path(str(out)))

        start_export_async(self, "Packaging Portable Forensic Bundle (.zip)...", _work, _done)

    def _import_bundle(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(self, "Open Portable Forensic Bundle (.zip)", "", "ZIP (*.zip)")
        if not path_str:
            return
        try:
            try:
                res = import_forensic_bundle_zip(self.ctx, Path(path_str))
            except BundleMergeRequired:
                choice = QMessageBox.question(
                    self, "Merge Bundle Into Workspace?",
                    "This workspace already contains investigation data. Merge the bundle into it?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if choice != QMessageBox.StandardButton.Yes:
                    return
                res = import_forensic_bundle_zip(self.ctx, Path(path_str), allow_merge=True)
            if res["already_imported"]:
                QMessageBox.information(self, "Bundle Already Imported", "This bundle is already saved in the current workspace.")
                return
            self.refresh()
            QMessageBox.information(
                self,
                "Bundle Loaded",
                f"Loaded {res['imported_findings']} findings, {res['imported_timeline']} timeline events.\n"
                f"Modules restored: {', '.join(res['modules']) or 'DB records'}",
            )
        except Exception as exc:
            QMessageBox.critical(self, "Bundle Import Failed", f"Could not import bundle:\n{exc}")

    def _open_history_report(self, row: int, _col: int) -> None:
        item = self.tbl_reports.item(row, 3)
        if item and Path(item.text()).is_file():
            open_file_detached(Path(item.text()))
        else:
            QMessageBox.warning(self, "File Missing", "Report file not found at recorded path.")

    def refresh(self) -> None:
        case_id = self.ctx.current_case_id
        show_all = self.chk_all_history.isChecked()
        if not case_id and not show_all:
            self.tbl_reports.populate([])
            return
        reps = self.ctx.db.list_reports(None if show_all else case_id)
        self.tbl_reports.populate([
            [r["id"], r["title"], r["format"], r["output_path"], r["report_sha256"], r["generated_at"][:19]]
            for r in reps
        ])
