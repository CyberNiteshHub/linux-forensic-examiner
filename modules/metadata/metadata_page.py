"""Module 08: Linux File & Metadata Forensics — GUI Page."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QComboBox,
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
from app.models.forensic_models import FindingModel, Severity
from modules.metadata.metadata_service import extract_quick_preview, find_duplicate_files, inspect_file_metadata
from modules.system_triage.triage_service import collect_user_media
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader, PreviewPanel, export_multi_section_report


class MetadataPage(QWidget):
    """File signature, hashes (MD5/SHA1/SHA256/SHA512), entropy, EXIF/GPS/PDF/DOCX, and duplicate detector."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._inspected_file = ""
        self._duplicate_root = ""
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 10, 16, 12)
        layout.setSpacing(8)

        layout.addWidget(
            PageHeader(
                "File & Metadata",
                "Inspect file metadata and find duplicates.",
                badge_text="ExifTool + Python Parsers",
                badge_type="success",
            )
        )

        ctrl = CardFrame()
        cl = QVBoxLayout(ctrl)
        cl.setContentsMargins(10, 8, 10, 8)
        cl.setSpacing(6)

        r1 = QHBoxLayout()
        self.ed_file = QLineEdit()
        self.ed_file.setPlaceholderText("Select file to inspect metadata...")
        btn_f = QPushButton("Browse File...")
        btn_f.clicked.connect(self._browse_file)
        btn_run = QPushButton("Inspect File")
        btn_run.setObjectName("PrimaryButton")
        btn_run.clicked.connect(self._inspect_file)
        btn_exp = QPushButton("Export Report")
        btn_exp.clicked.connect(self._export)
        r1.addWidget(QLabel("File:"))
        r1.addWidget(self.ed_file, 1)
        r1.addWidget(btn_f)
        r1.addWidget(btn_run)
        r1.addWidget(btn_exp)
        cl.addLayout(r1)

        r2 = QHBoxLayout()
        self.ed_dup_dir = QLineEdit()
        self.ed_dup_dir.setPlaceholderText("Directory for duplicate scan (SHA-256)...")
        btn_d = QPushButton("Browse Dir...")
        btn_d.clicked.connect(self._browse_dir)
        btn_dup = QPushButton("Find Duplicates")
        btn_dup.clicked.connect(self._find_dups)
        btn_media = QPushButton("Auto-Scan User Media & Docs")
        btn_media.setObjectName("AutoButton")
        btn_media.clicked.connect(self._scan_media)
        r2.addWidget(QLabel("Folder:"))
        r2.addWidget(self.ed_dup_dir, 1)
        r2.addWidget(btn_d)
        r2.addWidget(btn_dup)
        r2.addWidget(btn_media)
        cl.addLayout(r2)
        layout.addWidget(ctrl)

        filter_bar = QHBoxLayout()
        filter_bar.setContentsMargins(0, 0, 0, 0)
        filter_bar.setSpacing(8)
        self.cmb_type = QComboBox()
        self.cmb_type.addItems(["All Types", "Images (.png/.jpg/...)", "PDF (.pdf)", "Office (.docx/.xlsx/.pptx)", "Videos (.mp4/.mkv/...)", "Text / Scripts (.txt/.md/.py/.sh)"])
        self.cmb_type.currentTextChanged.connect(lambda _t: self._apply_filter(self.ed_filter.text()))
        self.ed_filter = QLineEdit()
        self.ed_filter.setPlaceholderText("Filter by filename, folder, user, or SHA-256...")
        self.ed_filter.textChanged.connect(self._apply_filter)
        filter_bar.addWidget(QLabel("Type:"))
        filter_bar.addWidget(self.cmb_type)
        filter_bar.addWidget(QLabel("Search:"))
        filter_bar.addWidget(self.ed_filter, 1)
        layout.addLayout(filter_bar)

        self.tabs = QTabWidget()
        self.tbl_meta = ForensicTable(["Attribute", "Value"])
        self.tbl_dups = ForensicTable(["SHA-256", "Count", "File Paths"])

        # Media & Preview Tab
        t_media = QWidget()
        tml = QHBoxLayout(t_media)
        split = QSplitter(Qt.Orientation.Horizontal)
        self.tbl_media = ForensicTable(["User", "Type", "Filename", "Folder Path", "Size (B)", "Modified (UTC)", "SHA-256"])
        self.tbl_media.itemSelectionChanged.connect(self._on_media_select)
        self.tbl_media.cellDoubleClicked.connect(lambda _r, _c: self._inspect_selected_media())
        split.addWidget(self.tbl_media)

        self.preview_panel = PreviewPanel("Select an image, PDF, or text file to preview")
        self.btn_inspect_sel = QPushButton("Inspect Selected File Metadata")
        self.btn_inspect_sel.setObjectName("PrimaryButton")
        self.btn_inspect_sel.setEnabled(False)
        self.btn_inspect_sel.clicked.connect(self._inspect_selected_media)
        self._selected_media_path: Path | None = None
        self.preview_panel.footer_layout.addWidget(self.btn_inspect_sel)
        split.addWidget(self.preview_panel)
        split.setSizes([640, 420])
        tml.addWidget(split)

        self.tabs.addTab(t_media, "User Media & Preview")
        self.tabs.addTab(self.tbl_meta, "File & Embedded Metadata")
        self.tabs.addTab(self.tbl_dups, "Duplicate Files")
        layout.addWidget(self.tabs, 1)
        self.ctx.data_updated.connect(self._on_external_update)
        self._on_external_update("full_triage")

    def _browse_file(self) -> None:
        p, _ = QFileDialog.getOpenFileName(self, "Select File for Metadata Inspection")
        if p:
            self.ed_file.setText(p)

    def _browse_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Select Directory for Duplicate Detection")
        if d:
            self.ed_dup_dir.setText(d)

    def _inspect_file(self) -> None:
        p = Path(self.ed_file.text().strip())
        if not p.is_file():
            QMessageBox.warning(self, "Invalid File", "Select a valid file.")
            return
        case_id = self.ctx.current_case_id
        exiftool_path = self.ctx.tool_path("exiftool")

        def _work(progress_cb, is_cancelled):
            progress_cb(30, f"Hashing & extracting metadata for {p.name}...")
            return inspect_file_metadata(p, exiftool_path=exiftool_path)

        def _done(meta: dict) -> None:
            self._inspected_file = str(p)
            rows = [
                ["Filename", meta["name"]],
                ["Path", meta["path"]],
                ["Size (Bytes)", meta["size_bytes"]],
                ["Magic Type", meta["magic_type"]],
                ["Extension Mismatch", "YES (Suspicious)" if meta["extension_mismatch"] else "No"],
                ["Shannon Entropy", f"{meta['entropy']} / 8.0"],
                ["Permissions", f"{meta['perms']} (UID={meta['uid']}, GID={meta['gid']})"],
                ["Inode", meta["inode"]],
                ["Modified (UTC)", meta["mtime_utc"]],
                ["Metadata Changed (UTC)", meta["ctime_utc"]],
                ["Accessed (UTC)", meta["atime_utc"]],
                ["Timestamp Note", meta["timestamp_note"]],
                ["SHA-256", meta["hashes"]["sha256"]],
                ["SHA-512", meta["hashes"]["sha512"]],
                ["SHA-1", meta["hashes"]["sha1"]],
                ["MD5", meta["hashes"]["md5"]],
            ]
            if meta["gps"]:
                rows.append(["GPS Coordinates", f"{meta['gps']['latitude']}, {meta['gps']['longitude']}"])
            for k, v in meta["embedded_metadata"].items():
                rows.append([k, v])
            self.tbl_meta.populate(rows)
            self._apply_filter(self.ed_filter.text())
            self.tabs.setCurrentWidget(self.tbl_meta)

            if case_id:
                self.ctx.db.record_analysis_result(
                    case_id,
                    "metadata",
                    f"Inspected metadata for {p.name} ({meta['magic_type']}, entropy={meta['entropy']})",
                    meta,
                )
                if meta["extension_mismatch"]:
                    self.ctx.db.add_finding(
                        FindingModel(
                            case_id=case_id,
                            module="metadata",
                            category="Extension Mismatch",
                            title=f"Extension mismatch on {p.name}",
                            description=f"File signature is {meta['magic_type']}, but extension is {p.suffix}.",
                            severity=Severity.MEDIUM.value,
                            source_ref=str(p),
                        )
                    )
                if meta["entropy"] >= 7.2 and meta["magic_type"] in ("ELF Executable/Library", "Unknown / Text / Raw"):
                    self.ctx.db.add_finding(
                        FindingModel(
                            case_id=case_id,
                            module="metadata",
                            category="High Entropy File",
                            title=f"High entropy ({meta['entropy']}/8.0) on {p.name}",
                            description=f"File may be packed, obfuscated, or encrypted ({meta['magic_type']}).",
                            severity=Severity.MEDIUM.value,
                            source_ref=str(p),
                        )
                    )
                self.ctx.notify_data_updated("metadata")

        self.ctx.task_manager.submit("metadata", f"Inspect {p.name}", _work, case_id=case_id, on_finished=_done)

    def _find_dups(self) -> None:
        raw = self.ed_dup_dir.text().strip()
        if not raw:
            QMessageBox.warning(self, "Missing Directory", "Select a directory to scan for duplicate files.")
            return
        d = Path(raw)
        if not d.is_dir():
            QMessageBox.warning(self, "Invalid Directory", f"Directory not found: {d}")
            return
        case_id = self.ctx.current_case_id

        def _work(progress_cb, is_cancelled):
            progress_cb(25, f"Scanning {d} for duplicate files by size & SHA-256...")
            return find_duplicate_files(d)

        def _done(dups: list[dict]) -> None:
            self._duplicate_root = str(d)
            self.tbl_dups.populate([[x["sha256"], x["count"], " | ".join(x["paths"])] for x in dups])
            self._apply_filter(self.ed_filter.text())
            self.tabs.setCurrentWidget(self.tbl_dups)
            if case_id:
                self.ctx.db.record_analysis_result(
                    case_id,
                    "metadata",
                    f"Duplicate scan in {d}: {len(dups)} duplicate hash groups",
                    {"directory": str(d), "duplicate_groups": dups},
                )
            if not dups:
                QMessageBox.information(self, "Duplicate Scan", f"No duplicate files found in {d}.")

        self.ctx.task_manager.submit("metadata", f"Find duplicates in {d.name}", _work, case_id=case_id, on_finished=_done)

    def _inspect_selected_media(self) -> None:
        if self._selected_media_path and self._selected_media_path.is_file():
            self.ed_file.setText(str(self._selected_media_path))
            self._inspect_file()

    def _apply_filter(self, text: str) -> None:
        q = text.strip().lower()
        t_filter = self.cmb_type.currentText() if hasattr(self, "cmb_type") else "All Types"

        for r in range(self.tbl_media.rowCount()):
            kind = (self.tbl_media.item(r, 1).text() if self.tbl_media.item(r, 1) else "").lower()
            fname = (self.tbl_media.item(r, 2).text() if self.tbl_media.item(r, 2) else "").lower()
            type_ok = True
            if t_filter.startswith("Images"):
                type_ok = kind == "image"
            elif t_filter.startswith("PDF"):
                type_ok = fname.endswith(".pdf")
            elif t_filter.startswith("Office"):
                type_ok = fname.endswith((".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"))
            elif t_filter.startswith("Videos"):
                type_ok = kind == "video"
            elif t_filter.startswith("Text"):
                type_ok = fname.endswith((".txt", ".md", ".log", ".csv", ".json", ".py", ".sh"))

            if not type_ok:
                self.tbl_media.setRowHidden(r, True)
                continue
            if not q:
                self.tbl_media.setRowHidden(r, False)
            else:
                row_txt = " ".join(
                    self.tbl_media.item(r, c).text().lower() if self.tbl_media.item(r, c) else ""
                    for c in range(self.tbl_media.columnCount())
                )
                self.tbl_media.setRowHidden(r, q not in row_txt)

        for tbl in (self.tbl_meta, self.tbl_dups):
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
        kpis = [
            ("User Media & Docs", self.tbl_media.rowCount()),
            ("Metadata Fields", self.tbl_meta.rowCount()),
            ("Duplicate Groups", self.tbl_dups.rowCount()),
        ]
        sections = [
            ("media", "User Media & Documents", self.tbl_media),
            ("metadata", "File & Embedded Metadata", self.tbl_meta),
            ("duplicates", "Duplicate Files", self.tbl_dups),
        ]
        export_multi_section_report(
            self,
            "File & Metadata Forensics Report",
            " | ".join(
                label for label in (
                    f"Inspected file: {self._inspected_file}" if self._inspected_file else "",
                    f"Duplicate scan folder: {self._duplicate_root}" if self._duplicate_root else "",
                    "Media sources are listed in the media table.",
                )
                if label
            ),
            kpis,
            sections,
            "linux_metadata_forensics_report",
        )

    def _scan_media(self) -> None:
        case_id = self.ctx.current_case_id

        def _work(progress_cb, is_cancelled):
            progress_cb(30, "Scanning user Pictures, Downloads, Documents, Videos, Desktop...")
            return collect_user_media()

        def _done(rows: list[dict]) -> None:
            if case_id:
                self.ctx.db.record_analysis_result(
                    case_id, "metadata", "Auto-scan user media and documents", {"media_files": rows}
                )
            if hasattr(self.ctx, "triage_cache"):
                self.ctx.triage_cache["media"] = rows
            self._populate_media(rows)
            self.tabs.setCurrentIndex(0)

        self.ctx.task_manager.submit("metadata", "Auto-Scan User Media", _work, case_id=case_id, on_finished=_done)

    def _populate_media(self, rows: list[dict]) -> None:
        self._media_rows = rows
        self._selected_media_path = None
        self.btn_inspect_sel.setEnabled(False)
        self.preview_panel.set_text("Media preview", "Select a local file to preview.")
        self.tbl_media.populate([
            [m["user"], m["kind"], m["name"], m["folder"], m["size_bytes"], m["modified_utc"][:19], m["sha256"]]
            for m in rows
        ], row_data=rows)

    def _on_external_update(self, source: str) -> None:
        if source in ("bundle_import", "full_triage") and hasattr(self.ctx, "triage_cache"):
            if "media" in self.ctx.triage_cache:
                self._populate_media(self.ctx.triage_cache["media"])

    def _on_media_select(self) -> None:
        row = self.tbl_media.currentRow()
        if row < 0 or not hasattr(self, "_media_rows"):
            return
        record = self.tbl_media.item(row, 0).data(Qt.ItemDataRole.UserRole)
        if record.get("_bundle_imported"):
            self._selected_media_path = None
            self.btn_inspect_sel.setEnabled(False)
            self.preview_panel.set_text("Bundle file reference", "Browse to a local copy to inspect this file.")
            return
        name = self.tbl_media.item(row, 2).text()
        folder = self.tbl_media.item(row, 3).text()
        kind = self.tbl_media.item(row, 1).text()
        full_path = Path(folder) / name
        self._selected_media_path = full_path if full_path.is_file() else None
        self.btn_inspect_sel.setEnabled(self._selected_media_path is not None)
        title = f"{kind}: {full_path}"
        prev = extract_quick_preview(full_path)
        if prev["kind"] == "image" and full_path.is_file():
            self.preview_panel.set_image(title, full_path)
        else:
            self.preview_panel.set_text(title, prev["text"])
