"""Module 09: Steganography Forensics — GUI Page."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.app_context import AppContext
from app.models.forensic_models import FindingModel
from app.security.forensic_security import safe_extract_dir
from modules.steganography.stego_service import analyze_steganography
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader, PreviewPanel, export_multi_section_report, open_file_detached


class SteganographyPage(QWidget):
    """Image structure, LSB, trailing payload, entropy, and Steghide/zsteg/Binwalk analyzer."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._analyzed_file = ""
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 10, 16, 12)
        layout.setSpacing(8)

        layout.addWidget(
            PageHeader(
                "Steganography",
                "Inspect files for hidden or appended data.",
                badge_text="Isolated Extraction Only",
                badge_type="success",
            )
        )

        ctrl = CardFrame()
        cl = QVBoxLayout(ctrl)
        cl.setContentsMargins(10, 8, 10, 8)
        cl.setSpacing(6)

        r1 = QHBoxLayout()
        self.ed_file = QLineEdit()
        self.ed_file.setPlaceholderText("Select image or media file (.png, .bmp, .jpg, .wav)...")
        btn_b = QPushButton("Browse...")
        btn_b.clicked.connect(self._browse)
        btn_run = QPushButton("Analyze")
        btn_run.setObjectName("PrimaryButton")
        btn_run.clicked.connect(lambda: self._run(extract=False))
        btn_ext = QPushButton("Extract Payloads (Isolated)")
        btn_ext.clicked.connect(lambda: self._run(extract=True))
        btn_export = QPushButton("Export Report")
        btn_export.clicked.connect(self._export)
        r1.addWidget(QLabel("Target File:"))
        r1.addWidget(self.ed_file, 1)
        r1.addWidget(btn_b)
        r1.addWidget(btn_run)
        r1.addWidget(btn_ext)
        r1.addWidget(btn_export)
        cl.addLayout(r1)

        r2 = QHBoxLayout()
        self.ed_pass = QLineEdit()
        self.ed_pass.setPlaceholderText("Optional Steghide passphrase (leave blank for empty)...")
        self.ed_filter = QLineEdit()
        self.ed_filter.setPlaceholderText("Filter findings or extracted files...")
        self.ed_filter.textChanged.connect(self._apply_filter)
        btn_open_ext = QPushButton("Open Extracted Folder")
        btn_open_ext.clicked.connect(self._open_extract_dir)
        r2.addWidget(QLabel("Passphrase:"))
        r2.addWidget(self.ed_pass, 1)
        r2.addWidget(QLabel("Filter:"))
        r2.addWidget(self.ed_filter, 1)
        r2.addWidget(btn_open_ext)
        cl.addLayout(r2)
        layout.addWidget(ctrl)

        self.tabs = QTabWidget()

        t_find = QWidget()
        tfl = QHBoxLayout(t_find)
        tfl.setContentsMargins(0, 0, 0, 0)
        split = QSplitter(Qt.Orientation.Horizontal)
        self.tbl_findings = ForensicTable(["Check", "Severity", "Details"])
        split.addWidget(self.tbl_findings)

        self.preview_panel = PreviewPanel("Select an image file and run Analyze.")
        split.addWidget(self.preview_panel)
        split.setSizes([660, 380])
        tfl.addWidget(split)

        self.tbl_extracted = ForensicTable(["Filename", "Origin", "Detected Type", "Size (B)", "SHA-256", "Saved Path"])
        self.txt_ext = QTextEdit()
        self.txt_ext.setReadOnly(True)
        self.tabs.addTab(t_find, "Structural & LSB Findings")
        self.tabs.addTab(self.tbl_extracted, "Extracted Evidence (Isolated)")
        self.tabs.addTab(self.txt_ext, "External Engines (Binwalk / Steghide / zsteg)")
        layout.addWidget(self.tabs, 1)

    def _browse(self) -> None:
        p, _ = QFileDialog.getOpenFileName(self, "Select Image / File")
        if p:
            self.ed_file.setText(p)
            self._update_preview(Path(p))

    def _update_preview(self, p: Path) -> None:
        if p.is_file() and p.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"}:
            self.preview_panel.set_image(f"Target: {p.name}", p)
        else:
            self.preview_panel.set_text(f"Target: {p.name}", f"{p}\n\n(No visual image preview for this file type)")

    def _open_extract_dir(self) -> None:
        case_id = self.ctx.current_case_id or "UNASSIGNED"
        ext_dir = safe_extract_dir(self.ctx.config.extracted_dir, case_id, "steganography")
        ext_dir.mkdir(parents=True, exist_ok=True)
        open_file_detached(ext_dir)

    def _run(self, extract: bool = False) -> None:
        p = Path(self.ed_file.text().strip())
        if not p.is_file():
            QMessageBox.warning(self, "Invalid File", "Select a valid file.")
            return
        self._update_preview(p)
        case_id = self.ctx.current_case_id or "UNASSIGNED"
        ext_dir = safe_extract_dir(self.ctx.config.extracted_dir, case_id, "steganography")
        passphrase = self.ed_pass.text()

        def _work(progress_cb, is_cancelled):
            progress_cb(30, f"Analyzing {p.name} for steganography...")
            return analyze_steganography(p, extract_dir=ext_dir, passphrase=passphrase, run_extract=extract)

        def _done(res: dict) -> None:
            self._analyzed_file = str(p)
            self.tbl_findings.populate([
                [f["check"], f["severity"], f["detail"]]
                for f in res["findings"]
            ])
            self.tbl_extracted.populate([
                [e["name"], e["origin"], e["magic_type"], e["size_bytes"], e["sha256"], e["path"]]
                for e in res.get("extracted_files", [])
            ])
            self._apply_filter(self.ed_filter.text())
            ext_text = "\n\n".join(f"=== {k.upper()} ===\n{v}" for k, v in res["external_outputs"].items())
            self.txt_ext.setPlainText(
                f"File: {res['file']} | Magic: {res['magic_type']} | Entropy: {res['entropy']}\n\n{ext_text}"
            )
            if self.ctx.current_case_id:
                self.ctx.db.record_analysis_result(
                    self.ctx.current_case_id,
                    "steganography",
                    f"Analyzed {p.name}: {len(res['findings'])} stego checks, {len(res.get('extracted_files', []))} extracted",
                    res,
                )
                for f in res["findings"]:
                    if f["severity"] in ("High", "Medium"):
                        self.ctx.db.add_finding(
                            FindingModel(
                                case_id=self.ctx.current_case_id,
                                module="steganography",
                                category=f["check"],
                                title=f"{f['check']} in {p.name}",
                                description=f["detail"],
                                severity=f["severity"],
                                source_ref=str(p),
                            )
                        )
                self.ctx.notify_data_updated("steganography")

        self.ctx.task_manager.submit("steganography", f"Stego scan {p.name}", _work, case_id=self.ctx.current_case_id, on_finished=_done)

    def _apply_filter(self, text: str) -> None:
        q = text.strip().lower()
        for tbl in (self.tbl_findings, self.tbl_extracted):
            for r in range(tbl.rowCount()):
                if not q:
                    tbl.setRowHidden(r, False)
                else:
                    row_txt = " ".join(
                        tbl.item(r, c).text().lower() if tbl.item(r, c) else ""
                        for c in range(tbl.columnCount())
                    )
                    tbl.setRowHidden(r, q not in row_txt)

    def _export(self) -> None:
        target_name = Path(self.ed_file.text().strip()).name if self.ed_file.text().strip() else "None"
        export_multi_section_report(
            self,
            "Steganography Report",
            f"Analyzed file: {self._analyzed_file or 'No analysis has been run'}",
            [
                ("Target File", target_name),
                ("Findings", self.tbl_findings.rowCount()),
                ("Extracted Files", self.tbl_extracted.rowCount()),
            ],
            [
                ("findings", "Structural & LSB Findings", self.tbl_findings),
                ("extracted", "Extracted Evidence (Isolated)", self.tbl_extracted),
            ],
            "steganography_report",
        )
