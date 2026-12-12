"""Module 05: Linux User Activity Forensics — GUI Page."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QFileDialog,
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
from modules.user_activity.user_activity_service import analyze_user_activity, user_activity_timeline_events
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader, export_multi_section_report


class UserActivityPage(QWidget):
    """Linux user accounts, bash/zsh/fish history, SSH/sudo/su auth events, and desktop recent files."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._data: dict = {}
        self._build_ui()
        self.ctx.data_updated.connect(self._on_external_update)
        self._on_external_update("full_triage")

    def _on_external_update(self, source: str) -> None:
        if source in ("bundle_import", "full_triage") and "user_activity" in self.ctx.triage_cache:
            res = self.ctx.triage_cache["user_activity"]
            if isinstance(res, dict):
                self._apply_result(res)

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(
            PageHeader(
                "User Activity",
                "Reconstruct accounts, bash/zsh/fish shell histories, SSH/sudo/su authentication, and desktop recent files.",
                badge_text="History != Proof of Execution",
                badge_type="warning",
            )
        )

        ctrl = CardFrame()
        cl = QHBoxLayout(ctrl)
        cl.setContentsMargins(14, 10, 14, 10)
        self.ed_root = QLineEdit()
        self.ed_root.setPlaceholderText("Path to Linux root or user home directory...")
        btn_browse = QPushButton("Browse...")
        btn_browse.clicked.connect(self._browse)
        btn_auto = QPushButton("Auto-Detect System (/)")
        btn_auto.setObjectName("AutoButton")
        btn_auto.clicked.connect(self._auto_detect)
        btn_run = QPushButton("Analyze User Activity")
        btn_run.setObjectName("PrimaryButton")
        btn_run.clicked.connect(self._run)
        btn_export = QPushButton("Export Report (PDF / HTML / CSV / JSON)")
        btn_export.clicked.connect(self._export)
        cl.addWidget(QLabel("Target Path:"))
        cl.addWidget(self.ed_root, 1)
        cl.addWidget(btn_browse)
        cl.addWidget(btn_auto)
        cl.addWidget(btn_run)
        cl.addWidget(btn_export)
        layout.addWidget(ctrl)

        fbar = QHBoxLayout()
        self.ed_filter = QLineEdit()
        self.ed_filter.setPlaceholderText("Filter by username or command...")
        self.ed_filter.textChanged.connect(self._render_shell)
        fbar.addWidget(QLabel("Filter:"))
        fbar.addWidget(self.ed_filter, 1)
        layout.addLayout(fbar)

        self.tabs = QTabWidget()
        self.tbl_users = ForensicTable(["Username", "UID", "GID", "Groups", "Home", "Shell", "GECOS"])
        self.tbl_shell = ForensicTable(["User", "Shell", "Line", "Timestamp (UTC)", "Command", "Forensic Note"])
        self.tbl_auth = ForensicTable(["Event Type", "User", "Source IP", "Timestamp (Raw)", "Details", "Source"])
        self.tbl_utmp = ForensicTable(["Log", "Record Type", "User", "TTY", "Host", "PID", "Timestamp (UTC)"])
        self.tbl_recent = ForensicTable(["User", "File URI", "Added", "Modified", "Visited"])

        self.tabs.addTab(self.tbl_users, "User Accounts")
        self.tabs.addTab(self.tbl_shell, "Shell History")
        self.tabs.addTab(self.tbl_auth, "Login / SSH / Sudo Activity")
        self.tabs.addTab(self.tbl_utmp, "Binary wtmp / btmp / utmp / lastlog")
        self.tabs.addTab(self.tbl_recent, "Recent Desktop Files")
        layout.addWidget(self.tabs, 1)

    def _browse(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Select Linux Root or Home Directory")
        if d:
            self.ed_root.setText(d)

    def _auto_detect(self) -> None:
        target = Path("/") if Path("/etc/passwd").is_file() else Path.home()
        self.ed_root.setText(str(target))
        self._run()

    def _run(self) -> None:
        root = Path(self.ed_root.text().strip())
        if not root.is_dir():
            QMessageBox.warning(self, "Invalid Directory", "Select a valid Linux root or home directory.")
            return
        case_id = self.ctx.current_case_id

        def _work(progress_cb, is_cancelled):
            progress_cb(25, f"Parsing user artifacts under {root}...")
            return analyze_user_activity(root)

        def _done(res: dict) -> None:
            self.ctx.triage_cache["user_activity"] = res
            self._apply_result(res)
            if case_id:
                self.ctx.db.record_analysis_result(
                    case_id,
                    "user_activity",
                    f"Analyzed {len(res['users'])} users, {len(res['shell_history'])} shell commands, {len(res['auth_events'])} auth events",
                    res,
                )
                self.ctx.db.add_timeline_events(user_activity_timeline_events(case_id, res), deduplicate=True)
                self.ctx.notify_data_updated("user_activity")

        self.ctx.task_manager.submit("user_activity", f"User activity ({root.name})", _work, case_id=case_id, on_finished=_done)

    def _apply_result(self, res: dict) -> None:
        self._data = res
        self.tbl_users.populate([
            [u["username"], u["uid"], u["gid"], u["groups"], u["home"], u["shell"], u["gecos"]]
            for u in res.get("users", [])
        ])
        self._render_shell()
        self.tbl_auth.populate([
            [a["event_type"], a["user"], a["source_ip"], a["raw_ts"], a["detail"], a["source"]]
            for a in res.get("auth_events", [])
        ])
        utmp_rows = [
            [u["source_type"], u["record_type"], u["user"], u["tty"], u["host"], u["pid"], u["timestamp_utc"][:19]]
            for u in res.get("utmp_records", [])
        ] + [
            ["lastlog", "LASTLOG", f"UID {l['uid']}", l["tty"], l["host"], "-", l["timestamp_utc"][:19]]
            for l in res.get("lastlog_records", [])
        ]
        self.tbl_utmp.populate(utmp_rows)
        self.tbl_recent.populate([
            [r["user"], r["href"], r["added"], r["modified"], r["visited"]]
            for r in res.get("recent_files", [])
        ])

    def _render_shell(self) -> None:
        q = self.ed_filter.text().strip().lower()
        rows = []
        for s in self._data.get("shell_history", []):
            if q and q not in (s["user"] + s["command"]).lower():
                continue
            rows.append([s["user"], s["shell"], s["line"], s["timestamp_utc"][:19], s["command"], s["note"]])
        self.tbl_shell.populate(rows)

    def _export(self) -> None:
        kpis = [
            ("User Accounts", self.tbl_users.rowCount()),
            ("Shell Commands", self.tbl_shell.rowCount()),
            ("Auth / Sudo / SSH", self.tbl_auth.rowCount()),
            ("wtmp / lastlog", self.tbl_utmp.rowCount()),
            ("Recent Files", self.tbl_recent.rowCount()),
        ]
        sections = [
            ("users", "User Accounts", self.tbl_users),
            ("shell", "Shell History", self.tbl_shell),
            ("auth", "Login / SSH / Sudo Activity", self.tbl_auth),
            ("utmp", "Binary wtmp / btmp / utmp / lastlog", self.tbl_utmp),
            ("recent", "Recent Desktop Files", self.tbl_recent),
        ]
        export_multi_section_report(
            self,
            "User Activity Forensics Report",
            f"Target: {self.ed_root.text().strip() or '/'}",
            kpis,
            sections,
            "linux_user_activity_report",
        )
