"""Module 02: Linux Configuration & Persistence Forensics — GUI Page."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from PySide6.QtCore import Qt

from app.core.app_context import AppContext
from app.models.forensic_models import FindingModel, TimelineEventModel
from modules.configuration_persistence.persistence_service import analyze_linux_configuration
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader, export_rows_dialog


CATEGORIES = [
    "All",
    "User Persistence",
    "Systemd Persistence",
    "Cron Persistence",
    "SSH Persistence",
    "Shell Persistence",
    "Kernel Persistence",
    "Desktop Autostart",
    "Dynamic Library Persistence",
    "Other Configuration",
]


class PersistencePage(QWidget):
    """Persistence Explorer for Linux configuration, systemd, cron, SSH, shell, and LD_PRELOAD artifacts."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._entries: list[dict] = []
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(
            PageHeader(
                "Linux Configuration & Persistence Forensics",
                "Examine /etc/*, systemd units, cron jobs, SSH keys, shell startup scripts, sudoers, and ld.so.preload.",
                badge_text="Linux Native Engine",
                badge_type="success",
            )
        )

        ctrl = CardFrame()
        cl = QHBoxLayout(ctrl)
        cl.setContentsMargins(14, 10, 14, 10)
        self.ed_root = QLineEdit()
        self.ed_root.setPlaceholderText("Path to Linux root (/ or mounted/extracted rootfs)...")
        btn_browse = QPushButton("Browse Root...")
        btn_browse.clicked.connect(self._browse_root)
        btn_auto = QPushButton("Auto-Detect System (/)")
        btn_auto.setObjectName("AutoButton")
        btn_auto.clicked.connect(self._auto_detect)
        btn_scan = QPushButton("Analyze Configuration & Persistence")
        btn_scan.setObjectName("PrimaryButton")
        btn_scan.clicked.connect(self._run_scan)
        cl.addWidget(QLabel("Target Root:"), 0)
        cl.addWidget(self.ed_root, 1)
        cl.addWidget(btn_browse)
        cl.addWidget(btn_auto)
        cl.addWidget(btn_scan)
        layout.addWidget(ctrl)

        fbar = QHBoxLayout()
        self.cmb_cat = QComboBox()
        self.cmb_cat.addItems(CATEGORIES)
        self.cmb_cat.currentTextChanged.connect(self._apply_filter)
        self.cmb_risk = QComboBox()
        self.cmb_risk.addItems(["All Risks", "High", "Medium", "Low", "Info"])
        self.cmb_risk.currentTextChanged.connect(self._apply_filter)
        self.ed_search = QLineEdit()
        self.ed_search.setPlaceholderText("Search artifact name, path, or summary...")
        self.ed_search.textChanged.connect(self._apply_filter)
        btn_export = QPushButton("Export Findings")
        btn_export.clicked.connect(self._export)
        fbar.addWidget(QLabel("Category:"))
        fbar.addWidget(self.cmb_cat)
        fbar.addWidget(QLabel("Risk:"))
        fbar.addWidget(self.cmb_risk)
        fbar.addWidget(self.ed_search, 1)
        fbar.addWidget(btn_export)
        layout.addLayout(fbar)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.tbl = ForensicTable(["Category", "Name", "Risk", "Summary", "Modified (UTC)", "Source Path", "SHA-256"])
        self.tbl.itemSelectionChanged.connect(self._on_select)
        splitter.addWidget(self.tbl)

        self.detail_box = QTextEdit()
        self.detail_box.setReadOnly(True)
        self.detail_box.setPlaceholderText("Select an entry above to inspect its forensic explanation, evidence reference, and file excerpt...")
        splitter.addWidget(self.detail_box)
        splitter.setSizes([420, 180])
        layout.addWidget(splitter, 1)

    def _browse_root(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Select Linux Root Directory")
        if d:
            self.ed_root.setText(d)

    def _auto_detect(self) -> None:
        target = Path("/") if Path("/etc").is_dir() else Path.home()
        self.ed_root.setText(str(target))
        self._run_scan()

    def _run_scan(self) -> None:
        root = Path(self.ed_root.text().strip())
        if not root.is_dir():
            QMessageBox.warning(self, "Invalid Root", "Select a valid Linux root or extracted rootfs directory.")
            return
        case_id = self.ctx.current_case_id

        def _work(progress_cb, is_cancelled):
            progress_cb(20, f"Scanning configuration & persistence under {root}...")
            return analyze_linux_configuration(root)

        def _done(res: dict) -> None:
            self._entries = res["entries"]
            self._apply_filter()
            if case_id:
                self.ctx.db.record_analysis_result(
                    case_id,
                    "configuration_persistence",
                    f"Analyzed {len(res['entries'])} configuration/persistence artifacts under {root}",
                    {"users": len(res["users"]), "entries": len(res["entries"]), "system_info": res["system_info"]},
                )
                tl = []
                for e in res["entries"]:
                    if e["risk"] in ("High", "Medium"):
                        self.ctx.db.add_finding(
                            FindingModel(
                                case_id=case_id,
                                module="configuration_persistence",
                                category=e["category"],
                                title=e["name"],
                                description=f"{e['summary']} — {e['explanation']}",
                                severity=e["risk"],
                                source_ref=e["source_path"],
                                timestamp=e["mtime_utc"],
                            )
                        )
                    if e["mtime_utc"]:
                        tl.append(
                            TimelineEventModel(
                                case_id=case_id,
                                timestamp_utc=e["mtime_utc"],
                                source_module="configuration_persistence",
                                category=e["category"],
                                summary=f"{e['name']}: {e['summary']}",
                                source_ref=e["source_path"],
                                severity=e["risk"],
                            )
                        )
                self.ctx.db.add_timeline_events(tl)
                self.ctx.notify_data_updated("configuration_persistence")

        self.ctx.task_manager.submit(
            module="configuration_persistence",
            title=f"Persistence scan ({root.name})",
            fn=_work,
            case_id=case_id,
            on_finished=_done,
        )

    def _apply_filter(self) -> None:
        cat = self.cmb_cat.currentText()
        risk = self.cmb_risk.currentText()
        q = self.ed_search.text().strip().lower()
        rows = []
        for e in self._entries:
            if cat != "All" and e["category"] != cat:
                continue
            if risk != "All Risks" and e["risk"] != risk:
                continue
            if q and q not in (e["name"] + e["summary"] + e["source_path"]).lower():
                continue
            rows.append([
                e["category"],
                e["name"],
                e["risk"],
                e["summary"],
                e["mtime_utc"][:19],
                e["source_path"],
                e["sha256"],
            ])
        self.tbl.populate(rows)

    def _on_select(self) -> None:
        row = self.tbl.currentRow()
        if row < 0:
            return
        src = self.tbl.item(row, 5).text()
        name = self.tbl.item(row, 1).text()
        match = next((e for e in self._entries if e["source_path"] == src and e["name"] == name), None)
        if match:
            self.detail_box.setPlainText(
                f"Name: {match['name']}\n"
                f"Category: {match['category']} | Risk Indicator: {match['risk']}\n"
                f"Source Reference: {match['source_path']}\n"
                f"SHA-256: {match['sha256']}\n"
                f"Explanation: {match['explanation']}\n\n"
                f"--- Excerpt ---\n{match['raw_excerpt']}"
            )

    def _export(self) -> None:
        cols = ["Category", "Name", "Risk", "Summary", "Modified (UTC)", "Source Path", "SHA-256"]
        rows = [[self.tbl.item(r, c).text() for c in range(len(cols))] for r in range(self.tbl.rowCount())]
        export_rows_dialog(self, cols, rows, "linux_persistence_findings.csv")
