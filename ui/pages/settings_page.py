"""Settings & Forensic Tool Manager page."""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.app_context import AppContext
from app.core.logging_config import get_recent_logs
from app.integrations.tool_manager import check_python_libraries
from config.app_config import APP_NAME, APP_VERSION
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader


class SettingsPage(QWidget):
    """OS/Distro/Hardware inspection, external tool manager, theme/timezone, and DB backup."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._build_ui()
        self.refresh()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(
            PageHeader(
                "Settings & Tool Manager",
                "Inspect Linux environment, detect forensic utilities, configure paths, and manage application settings.",
                badge_text=f"v{APP_VERSION}",
                badge_type="success",
            )
        )

        self.tabs = QTabWidget()

        # Tab 1: External Tools
        t_tools = QWidget()
        tl = QVBoxLayout(t_tools)
        tbar = QHBoxLayout()
        btn_recheck = QPushButton("Recheck All Dependencies")
        btn_recheck.setObjectName("PrimaryButton")
        btn_recheck.clicked.connect(self._recheck_tools)
        tbar.addWidget(QLabel("Detected External Forensic Engines & Utilities"))
        tbar.addStretch()
        tbar.addWidget(btn_recheck)
        tl.addLayout(tbar)

        self.tbl_tools = ForensicTable(
            ["Tool", "Binary", "Category", "Status", "Version", "Path", "Install Command / Guidance"]
        )
        tl.addWidget(self.tbl_tools, 1)

        path_bar = QHBoxLayout()
        self.ed_tool_bin = QLineEdit()
        self.ed_tool_bin.setPlaceholderText("Binary name (e.g. vol, fls, exiftool)")
        self.ed_tool_path = QLineEdit()
        self.ed_tool_path.setPlaceholderText("Custom executable path...")
        btn_save_path = QPushButton("Set Custom Path")
        btn_save_path.clicked.connect(self._save_custom_path)
        path_bar.addWidget(self.ed_tool_bin, 1)
        path_bar.addWidget(self.ed_tool_path, 2)
        path_bar.addWidget(btn_save_path)
        tl.addLayout(path_bar)
        self.tabs.addTab(t_tools, "Forensic Tool Inventory")

        # Tab 2: System & Python Environment
        t_env = QWidget()
        el = QVBoxLayout(t_env)
        self.tbl_env = ForensicTable(["Property", "Detected Value"])
        self.tbl_libs = ForensicTable(["Python Library", "Version / Status"])
        el.addWidget(QLabel("Operating System & Hardware"))
        el.addWidget(self.tbl_env, 1)
        el.addWidget(QLabel("Python Forensic Libraries"))
        el.addWidget(self.tbl_libs, 1)
        self.tabs.addTab(t_env, "System & Python Environment")

        # Tab 3: Preferences & Backup
        t_pref = QWidget()
        pl = QVBoxLayout(t_pref)
        card = CardFrame()
        form = QFormLayout(card)
        form.setContentsMargins(16, 14, 16, 14)

        self.cmb_tz = QComboBox()
        self.cmb_tz.addItems(["UTC", "Asia/Kolkata", "America/New_York", "Europe/London", "Local System"])
        saved_tz = self.ctx.db.get_setting("timezone", self.ctx.config.timezone)
        if saved_tz:
            self.cmb_tz.setCurrentText(saved_tz)

        self.ed_ai_endpoint = QLineEdit(
            self.ctx.db.get_setting("ai_local_endpoint", self.ctx.config.ai_local_endpoint)
        )
        self.ed_ai_model = QLineEdit(
            self.ctx.db.get_setting("ai_local_model", self.ctx.config.ai_local_model)
        )

        btn_save_pref = QPushButton("Save Preferences")
        btn_save_pref.setObjectName("PrimaryButton")
        btn_save_pref.clicked.connect(self._save_preferences)

        btn_backup = QPushButton("Backup SQLite Database...")
        btn_backup.clicked.connect(self._backup_db)

        form.addRow("Display Timezone:", self.cmb_tz)
        form.addRow("Evidence Workspace:", QLabel(str(self.ctx.config.evidence_dir)))
        form.addRow("Database Path:", QLabel(str(self.ctx.config.db_path)))
        form.addRow("Local AI Endpoint (Offline):", self.ed_ai_endpoint)
        form.addRow("Local AI Model:", self.ed_ai_model)
        form.addRow("", btn_save_pref)
        form.addRow("Database Maintenance:", btn_backup)
        pl.addWidget(card)
        pl.addStretch()
        self.tabs.addTab(t_pref, "Preferences & Backup")

        # Tab 4: Application Logs
        t_logs = QWidget()
        ll = QVBoxLayout(t_logs)
        btn_ref_logs = QPushButton("Refresh Recent Logs")
        btn_ref_logs.clicked.connect(self._refresh_logs)
        ll.addWidget(btn_ref_logs, 0)
        self.tbl_logs = ForensicTable(["Timestamp", "Level", "Logger", "Message"])
        ll.addWidget(self.tbl_logs, 1)
        self.tabs.addTab(t_logs, "Application Logs")

        layout.addWidget(self.tabs, 1)

    def _save_custom_path(self) -> None:
        b = self.ed_tool_bin.text().strip()
        p = self.ed_tool_path.text().strip()
        if not b or not p:
            return
        paths = self.ctx.load_custom_tool_paths()
        paths[b] = p
        self.ctx.db.set_setting("custom_tool_paths", json.dumps(paths))
        self._recheck_tools()

    def _recheck_tools(self) -> None:
        self.ctx.refresh_tools()
        self.refresh()

    def _save_preferences(self) -> None:
        self.ctx.db.set_setting("timezone", self.cmb_tz.currentText())
        self.ctx.db.set_setting("ai_local_endpoint", self.ed_ai_endpoint.text().strip())
        self.ctx.db.set_setting("ai_local_model", self.ed_ai_model.text().strip())
        QMessageBox.information(self, "Saved", "Preferences saved to SQLite database.")

    def _backup_db(self) -> None:
        path_str, _ = QFileDialog.getSaveFileName(self, "Backup Database", "forensics_backup.db", "SQLite (*.db)")
        if path_str:
            self.ctx.db.backup_database(Path(path_str))
            QMessageBox.information(self, "Backup Complete", f"Database backed up to:\n{path_str}")

    def _refresh_logs(self) -> None:
        logs = get_recent_logs()
        self.tbl_logs.populate([
            [l["timestamp"][:19], l["level"], l["logger"], l["message"]]
            for l in reversed(logs)
        ])

    def refresh(self) -> None:
        self.tbl_tools.populate([
            [t.name, t.binary, t.category, t.status, t.version, t.path, t.install_hint]
            for t in self.ctx.tool_statuses
        ])
        self.tbl_env.populate([[k, v] for k, v in self.ctx.system_info.items()])
        libs = check_python_libraries()
        self.tbl_libs.populate([[k, v] for k, v in libs.items()])
        self._refresh_logs()
