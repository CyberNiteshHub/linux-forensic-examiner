"""Module 10: Linux Timeline & Correlation Analysis — GUI Page."""

from __future__ import annotations

from collections import Counter

from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.app_context import AppContext
from modules.timeline.timeline_service import correlate_timeline_events, format_timeline_utc
from ui.components.common_widgets import BarChartWidget, CardFrame, ForensicTable, PageHeader, export_multi_section_report


TL_COLS = [
    "Event ID",
    "Timestamp (UTC)",
    "Original Timestamp",
    "Timezone",
    "Source Module",
    "Category",
    "User",
    "Summary",
    "Severity",
    "Marker",
    "Notes",
    "Source Ref",
]


class TimelinePage(QWidget):
    """Unified forensic timeline, correlation summary, event markers/notes, and CSV/JSON export."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._events: list[dict] = []
        self._build_ui()
        self.ctx.case_changed.connect(lambda _: self.refresh())
        self.ctx.data_updated.connect(lambda _: self.refresh())
        self.refresh()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 10, 16, 12)
        layout.setSpacing(8)

        layout.addWidget(
            PageHeader(
                "Timeline & Correlation",
                "Unified UTC-normalized forensic timeline across logs, user activity, browser, USB, network, memory, and malware.",
                badge_text="Correlation != Causation",
                badge_type="warning",
            )
        )

        # Compact 2-row Filter Card
        fcard = CardFrame()
        fcl = QVBoxLayout(fcard)
        fcl.setContentsMargins(10, 8, 10, 8)
        fcl.setSpacing(6)

        fl1 = QHBoxLayout()
        self.cmb_mod = QComboBox()
        self.cmb_mod.addItems([
            "All",
            "system_triage",
            "logs",
            "user_activity",
            "browser",
            "usb_devices",
            "memory",
            "network",
            "metadata",
            "steganography",
            "malware",
            "filesystem",
            "configuration_persistence",
        ])
        self.cmb_mod.currentTextChanged.connect(self.refresh)

        self.cmb_sev = QComboBox()
        self.cmb_sev.addItems(["All", "High", "Medium", "Low", "Info"])
        self.cmb_sev.currentTextChanged.connect(self.refresh)

        self.ed_user = QLineEdit()
        self.ed_user.setPlaceholderText("Filter user...")
        self.ed_user.setMaximumWidth(130)
        self.ed_user.textChanged.connect(self.refresh)

        self.ed_kw = QLineEdit()
        self.ed_kw.setPlaceholderText("Keyword search in summary, notes, or source...")
        self.ed_kw.textChanged.connect(self.refresh)

        btn_refresh = QPushButton("Refresh")
        btn_refresh.clicked.connect(self.refresh)
        btn_export = QPushButton("Export Report")
        btn_export.setObjectName("PrimaryButton")
        btn_export.clicked.connect(self._export)

        fl1.addWidget(QLabel("Module:"))
        fl1.addWidget(self.cmb_mod)
        fl1.addWidget(QLabel("Severity:"))
        fl1.addWidget(self.cmb_sev)
        fl1.addWidget(QLabel("User:"))
        fl1.addWidget(self.ed_user)
        fl1.addWidget(self.ed_kw, 1)
        fl1.addWidget(btn_refresh)
        fl1.addWidget(btn_export)
        fcl.addLayout(fl1)

        fl2 = QHBoxLayout()
        self.ed_from = QLineEdit()
        self.ed_from.setPlaceholderText("From UTC (YYYY-MM-DD)...")
        self.ed_from.setMaximumWidth(180)
        self.ed_from.textChanged.connect(self.refresh)
        self.ed_to = QLineEdit()
        self.ed_to.setPlaceholderText("To UTC (YYYY-MM-DD)...")
        self.ed_to.setMaximumWidth(180)
        self.ed_to.textChanged.connect(self.refresh)
        btn_clear = QPushButton("Clear Filters")
        btn_clear.clicked.connect(self._clear_filters)
        fl2.addWidget(QLabel("Date From:"))
        fl2.addWidget(self.ed_from)
        fl2.addWidget(QLabel("Date To:"))
        fl2.addWidget(self.ed_to)
        fl2.addWidget(btn_clear)
        fl2.addStretch()
        fcl.addLayout(fl2)
        layout.addWidget(fcard)

        self.tabs = QTabWidget()

        # Tab 1: Chronological Event Table + Marker/Note editor
        t_ev = QWidget()
        tel = QVBoxLayout(t_ev)
        self.tbl = ForensicTable(TL_COLS)
        self.tbl.itemSelectionChanged.connect(self._on_event_selected)
        tel.addWidget(self.tbl, 1)

        note_bar = QHBoxLayout()
        self.ed_marker = QLineEdit()
        self.ed_marker.setPlaceholderText("Marker tag (e.g. PIVOT, INITIAL_ACCESS)...")
        self.ed_marker.setMaximumWidth(220)
        self.ed_note = QLineEdit()
        self.ed_note.setPlaceholderText("Investigator note for selected timeline event...")
        btn_save_note = QPushButton("Save Marker / Note")
        btn_save_note.clicked.connect(self._save_marker_note)
        note_bar.addWidget(QLabel("Selected Event:"))
        note_bar.addWidget(self.ed_marker)
        note_bar.addWidget(self.ed_note, 1)
        note_bar.addWidget(btn_save_note)
        tel.addLayout(note_bar)
        self.tabs.addTab(t_ev, "Chronological Timeline")

        # Tab 2: Visual Activity Charts
        t_chart = QWidget()
        tchl = QVBoxLayout(t_chart)
        self.chart_modules = BarChartWidget("Events by Forensic Module")
        self.chart_days = BarChartWidget("Events by UTC Date")
        tchl.addWidget(self.chart_modules)
        tchl.addWidget(self.chart_days)
        self.tabs.addTab(t_chart, "Activity Charts")

        # Tab 3: Cross-Module Correlation Table & Summary
        t_corr = QWidget()
        tcl = QVBoxLayout(t_corr)
        self.tbl_corr = ForensicTable(["Correlation Type", "Window / Subject", "Modules", "Events", "Details"])
        self.txt_corr = QTextEdit()
        self.txt_corr.setReadOnly(True)
        self.txt_corr.setMaximumHeight(160)
        tcl.addWidget(self.tbl_corr, 1)
        tcl.addWidget(self.txt_corr)
        self.tabs.addTab(t_corr, "Cross-Module Correlation")

        layout.addWidget(self.tabs, 1)

    def _clear_filters(self) -> None:
        self.cmb_mod.setCurrentIndex(0)
        self.cmb_sev.setCurrentIndex(0)
        self.ed_user.clear()
        self.ed_kw.clear()
        self.ed_from.clear()
        self.ed_to.clear()
        self.refresh()

    def _on_event_selected(self) -> None:
        row = self.tbl.currentRow()
        if row < 0:
            return
        m_item = self.tbl.item(row, 9)
        n_item = self.tbl.item(row, 10)
        self.ed_marker.setText(m_item.text() if m_item else "")
        self.ed_note.setText(n_item.text() if n_item else "")

    def refresh(self) -> None:
        if not self.ctx.current_case_id:
            self._events = []
            self.tbl.populate([])
            self.tbl_corr.populate([])
            self.txt_corr.setPlainText("Select an active investigation case to view its unified timeline.")
            return
        events = self.ctx.db.query_timeline(
            case_id=self.ctx.current_case_id,
            module=self.cmb_mod.currentText(),
            user=self.ed_user.text().strip() or None,
            keyword=self.ed_kw.text().strip() or None,
            severity=self.cmb_sev.currentText(),
            date_from=self.ed_from.text().strip() or None,
            date_to=self.ed_to.text().strip() or None,
            limit=-1,
        )
        for event in events:
            event["timestamp_utc"] = format_timeline_utc(event["timestamp_utc"])

        self._events = events
        self.tbl.populate([
            [
                e["id"],
                e["timestamp_utc"],
                e["original_timestamp"],
                e["timezone_info"],
                e["source_module"],
                e["category"],
                e["user"],
                e["summary"],
                e["severity"],
                e["marker"],
                e["notes"],
                e["source_ref"],
            ]
            for e in events
        ])

        by_mod = Counter(e["source_module"] for e in events)
        by_cat = Counter(e["category"] for e in events)
        by_day = Counter(e["timestamp_utc"][:10] for e in events if e["timestamp_utc"])
        self.chart_modules.set_data(dict(by_mod))
        self.chart_days.set_data(dict(by_day))

        corr_rows = correlate_timeline_events(events)
        self.tbl_corr.populate([
            [c["type"], c["subject"], c["modules"], c["count"], c["details"]]
            for c in corr_rows
        ])

        lines = [
            f"Total Matching Timeline Events: {len(events)}  |  Correlations Found: {len(corr_rows)}",
            f"Modules: {', '.join(f'{m} ({c})' for m, c in by_mod.most_common()) or 'None'}",
            f"Top Categories: {', '.join(f'{cat} ({c})' for cat, c in by_cat.most_common(8)) or 'None'}",
            "Forensic Note: Temporal proximity across modules indicates correlation, not proof of causation.",
        ]
        self.txt_corr.setPlainText("\n".join(lines))

    def _save_marker_note(self) -> None:
        row = self.tbl.currentRow()
        if row < 0:
            QMessageBox.information(self, "Select Event", "Select a timeline row first.")
            return
        ev_id = int(self.tbl.item(row, 0).text())
        self.ctx.db.update_timeline_note_marker(ev_id, self.ed_note.text().strip(), self.ed_marker.text().strip())
        self.refresh()

    def _export(self) -> None:
        kpis = [
            ("Timeline Events", self.tbl.rowCount()),
            ("Correlations", self.tbl_corr.rowCount()),
            ("Module Filter", self.cmb_mod.currentText()),
            ("Severity", self.cmb_sev.currentText()),
        ]
        sections = [
            ("timeline", "Chronological Forensic Timeline", self.tbl),
            ("correlations", "Cross-Module Correlation & User Pivots", self.tbl_corr),
        ]
        export_multi_section_report(
            self,
            "Forensic Timeline Report",
            f"Module={self.cmb_mod.currentText()} | Severity={self.cmb_sev.currentText()} | User={self.ed_user.text().strip() or 'All'}",
            kpis,
            sections,
            "forensic_timeline_report",
        )
